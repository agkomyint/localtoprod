//! Direct browser <-> agent link over a WebRTC data channel.
//!
//! The SDP offer/answer travels through the end-to-end encrypted relay, so the
//! DTLS fingerprints inside them are authenticated by the pairing secret: only
//! the paired browser can complete the handshake. After that, traffic flows
//! peer-to-peer (UDP hole punching via STUN) with no port forwarding.

use crate::{dispatch, State};
use anyhow::{anyhow, Result};
use rtc::ice::mdns::MulticastDnsMode;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::peer_connection::{
    MediaEngine, PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
    RTCIceGatheringState, RTCIceServer, RTCPeerConnectionState, RTCSessionDescription, Registry,
    SettingEngineBuilder,
};

pub type DcSlot = Arc<tokio::sync::Mutex<Option<Arc<dyn DataChannel>>>>;

/// Largest JSON message we put on the data channel; bigger ones use the relay.
pub const DC_MAX: usize = 60_000;

struct Handler {
    gen: u64,
    st: State,
    gathered: mpsc::Sender<()>,
    ended: mpsc::Sender<()>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            let _ = self.gathered.try_send(());
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        if matches!(state, RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed) {
            let _ = self.ended.try_send(());
        }
    }

    async fn on_data_channel(&self, dc: Arc<dyn DataChannel>) {
        if dc.label().await.ok().as_deref() == Some("screen") {
            tokio::spawn(crate::screen::serve(dc));
            return;
        }
        let st = self.st.clone();
        let gen = self.gen;
        tokio::spawn(async move {
            while let Some(ev) = dc.poll().await {
                match ev {
                    DataChannelEvent::OnOpen => {
                        if st.rtc_gen.load(Ordering::SeqCst) == gen {
                            *st.dc.lock().await = Some(dc.clone());
                            log!("● direct peer-to-peer link established");
                            crate::ui::SHARED.direct.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    DataChannelEvent::OnMessage(msg) => {
                        if let Ok(m) = serde_json::from_slice::<Value>(&msg.data) {
                            dispatch(m, &st);
                        }
                    }
                    DataChannelEvent::OnClose => break,
                    _ => {}
                }
            }
            let mut slot = st.dc.lock().await;
            if slot.as_ref().is_some_and(|d| Arc::ptr_eq(d, &dc)) {
                *slot = None;
                log!("○ direct link closed, falling back to relay");
                crate::ui::SHARED.direct.store(false, std::sync::atomic::Ordering::Relaxed);
            }
        });
    }
}

/// Answer a browser's offer. Replaces any previous peer connection.
pub async fn answer(m: &Value, st: &State) -> Result<Value> {
    let offer = RTCSessionDescription::offer(m["sdp"].as_str().unwrap_or("").to_string())
        .map_err(|e| anyhow!("bad offer: {e}"))?;
    let gen = st.rtc_gen.fetch_add(1, Ordering::SeqCst) + 1;
    *st.dc.lock().await = None;

    let (gathered_tx, mut gathered_rx) = mpsc::channel(1);
    let (ended_tx, mut ended_rx) = mpsc::channel(1);
    let handler = Arc::new(Handler { gen, st: st.clone(), gathered: gathered_tx, ended: ended_tx });

    let config = RTCConfigurationBuilder::new()
        .with_ice_servers(vec![RTCIceServer {
            urls: vec!["stun:stun.l.google.com:19302".into(), "stun:stun.cloudflare.com:3478".into()],
            ..Default::default()
        }])
        .build();
    // Browsers hide LAN IPs behind mDNS names; resolve them so same-network links work.
    let settings = SettingEngineBuilder::new().with_multicast_dns_mode(MulticastDnsMode::QueryOnly).build();

    let pc = PeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(MediaEngine::default())
        .with_interceptor_registry(Registry::new())
        .with_setting_engine(settings)
        .with_handler(handler)
        .with_udp_addrs(vec!["0.0.0.0:0".to_string()])
        .build()
        .await
        .map_err(|e| anyhow!("webrtc init: {e}"))?;

    pc.set_remote_description(offer).await.map_err(|e| anyhow!("{e}"))?;
    let ans = pc.create_answer(None).await.map_err(|e| anyhow!("{e}"))?;
    pc.set_local_description(ans).await.map_err(|e| anyhow!("{e}"))?;
    let _ = tokio::time::timeout(Duration::from_secs(5), gathered_rx.recv()).await;
    let sdp = pc.local_description().await.ok_or_else(|| anyhow!("no local description"))?.sdp;

    // Own the connection until it fails or a newer offer supersedes it.
    let st2 = st.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = ended_rx.recv() => break,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {
                    if st2.rtc_gen.load(Ordering::SeqCst) != gen { break; }
                }
            }
        }
        let _ = pc.close().await;
    });

    Ok(json!({ "sdp": sdp }))
}
