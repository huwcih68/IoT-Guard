use crate::{Device, Event};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

const LEASE_MS: i64 = 86_400_000;
const CONFLICT_MS: i64 = 600_000;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Observation {
    pub index: usize,
    pub outgoing: bool,
    pub conflict: bool,
}

pub(crate) struct Track {
    pub device: Device,
    pub observations: Vec<Observation>,
    seen_ips: HashSet<String>,
}

#[derive(Default)]
pub(crate) struct Inventory {
    by_ip: HashMap<String, (usize, i64)>,
    by_mac: HashMap<String, usize>,
    pub tracks: Vec<Track>,
}

pub(crate) fn local(ip: &str) -> bool {
    match ip.parse::<IpAddr>().map(|a| a.to_canonical()) {
        Ok(IpAddr::V4(v)) => v.is_private() || v.is_link_local() || v.is_loopback(),
        Ok(IpAddr::V6(v)) => v.is_unique_local() || v.is_unicast_link_local() || v.is_loopback(),
        _ => false,
    }
}

fn unicast(ip: &str) -> bool {
    ip.parse::<IpAddr>().is_ok_and(|a| {
        !a.is_multicast() && !a.is_unspecified() && !matches!(a, IpAddr::V4(v) if v.is_broadcast())
    })
}

fn mac_info(text: &str) -> Option<(String, bool)> {
    let text = text.to_ascii_lowercase().replace('-', ":");
    if text.len() != 17
        || text.split(':').count() != 6
        || !text
            .split(':')
            .all(|p| p.len() == 2 && p.bytes().all(|d| d.is_ascii_hexdigit()))
    {
        return None;
    }
    let first = u8::from_str_radix(text.get(..2)?, 16).ok()?;
    if first & 1 != 0 || text == "00:00:00:00:00:00" {
        return None;
    }
    Some((text, first & 2 != 0))
}

impl Inventory {
    /// The ledger sequence is append-only, but Zeek may close an old flow
    /// after a newer one. Keep the original registration order for IDs while
    /// using chronological observations for history, leases and detection.
    pub fn stabilize_ids(&mut self, events: &[Event], owners: &mut [Vec<String>]) {
        if events.windows(2).all(|pair| pair[0].ts <= pair[1].ts) {
            return;
        }
        let mut anchors: Vec<_> = self
            .tracks
            .iter()
            .enumerate()
            .filter_map(|(i, t)| {
                let first = t.observations.iter().min_by_key(|o| o.index)?;
                Some((first.index, !first.outgoing, i))
            })
            .collect();
        anchors.sort_unstable();
        let mut replacements = HashMap::with_capacity(anchors.len());
        for (pos, (index, inbound, track)) in anchors.into_iter().enumerate() {
            let e = &events[index];
            let (ip, mac) = if inbound {
                (&e.dst, &e.dst_mac)
            } else {
                (&e.src, &e.mac)
            };
            let address = mac.as_deref().and_then(mac_info).map(|(m, _)| m);
            let id = format!("{}@{}-{pos}", address.as_ref().unwrap_or(ip), e.ts);
            let old = std::mem::replace(&mut self.tracks[track].device.id, id.clone());
            replacements.insert(old, id);
        }
        for owner in owners.iter_mut().flatten() {
            if let Some(id) = replacements.get(owner) {
                owner.clone_from(id);
            }
        }
    }

    pub fn observe(&mut self, e: &Event, index: usize) -> Vec<String> {
        let mut owners = Vec::with_capacity(2);
        // With no private endpoint (e.g. a routed capture), track the origin provisionally.
        if local(&e.src) || (!local(&e.dst) && unicast(&e.src)) {
            owners.push(self.track(e, index, true));
        }
        if local(&e.dst) && e.dst != e.src {
            owners.push(self.track(e, index, false));
        }
        owners
    }

    fn track(&mut self, e: &Event, index: usize, outgoing: bool) -> String {
        let (ip, mac, host) = if outgoing {
            (
                &e.src,
                &e.mac,
                e.hostname.as_ref().filter(|h| !h.trim().is_empty()),
            )
        } else {
            (&e.dst, &e.dst_mac, None)
        };
        let info = mac.as_deref().and_then(mac_info);
        let randomized = info.as_ref().is_some_and(|(_, flag)| *flag);
        let mac = info.map(|(mac, _)| mac);
        let by_ip = self
            .by_ip
            .get(ip)
            .copied()
            .filter(|(_, t)| e.ts.saturating_sub(*t) <= LEASE_MS);
        let conflicts = |d: &Device| {
            d.mac
                .as_ref()
                .zip(mac.as_ref())
                .is_some_and(|(a, b)| a != b)
                || d.hostname
                    .as_ref()
                    .zip(host)
                    .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b))
        };
        let conflict = by_ip.is_some_and(|(i, t)| {
            e.ts.saturating_sub(t) < CONFLICT_MS
                && self.tracks[i]
                    .device
                    .mac
                    .as_ref()
                    .zip(mac.as_ref())
                    .is_some_and(|(a, b)| a != b)
        });
        let by_mac = mac
            .as_ref()
            .and_then(|m| self.by_mac.get(m).copied())
            .filter(|i| {
                let d = &self.tracks[*i].device;
                !conflicts(d)
                    && e.ts.saturating_sub(d.last) <= LEASE_MS
                    && (!randomized || *ip == d.ip || (host.is_some() && d.hostname.is_some()))
            });
        let previous = by_mac.or_else(|| {
            by_ip
                .map(|(i, _)| i)
                .filter(|i| !conflicts(&self.tracks[*i].device))
        });
        let pos = previous.unwrap_or_else(|| {
            let pos = self.tracks.len();
            let id = format!("{}@{}-{pos}", mac.as_ref().unwrap_or(ip), e.ts);
            let device = Device {
                id,
                first: e.ts,
                ..Default::default()
            };
            self.tracks.push(Track {
                device,
                observations: vec![],
                seen_ips: HashSet::new(),
            });
            pos
        });
        let track = &mut self.tracks[pos];
        let d = &mut track.device;
        if let Some(m) = mac {
            self.by_mac.insert(m.clone(), pos);
            d.mac = Some(m);
            d.randomized = randomized;
        }
        if let Some(h) = host {
            d.hostname = Some(h.clone());
        }
        if track.seen_ips.insert(ip.clone()) {
            d.ips.push(ip.clone());
        }
        d.ip = ip.clone();
        d.name = d.hostname.clone().unwrap_or_else(|| ip.clone());
        d.last = e.ts;
        d.identity_confidence = match (d.mac.is_some(), d.hostname.is_some(), d.randomized) {
            (true, true, false) => 0.95,
            (true, _, false) => 0.8,
            (true, _, true) => 0.6,
            (false, true, _) => 0.45,
            _ => 0.25,
        };
        self.by_ip.insert(ip.clone(), (pos, e.ts));
        track.observations.push(Observation {
            index,
            outgoing,
            conflict,
        });
        d.id.clone()
    }
}
