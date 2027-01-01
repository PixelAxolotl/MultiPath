//! Swaps the shared adapter's internal address for one VPN config's own
//! address on the way out and back, and splits outgoing packets to the tunnel
//! MTU.

use std::net::Ipv4Addr;

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;
const MORE_FRAGMENTS: u16 = 0x2000;
const DONT_FRAGMENT: u16 = 0x4000;
const FRAGMENT_OFFSET_MASK: u16 = 0x1fff;
const FRAGMENT_UNIT: usize = 8;

pub struct Translator {
    internal: Ipv4Addr,
    external: Ipv4Addr,
    mtu: u16,
}

#[derive(Clone, Copy)]
struct IpHeader {
    header_len: usize,
    total_len: usize,
    fragment: u16,
    protocol: u8,
    source: Ipv4Addr,
    destination: Ipv4Addr,
}

impl IpHeader {
    fn first_fragment(&self) -> bool {
        self.fragment & FRAGMENT_OFFSET_MASK == 0
    }

    fn offset_units(&self) -> usize {
        usize::from(self.fragment & FRAGMENT_OFFSET_MASK)
    }
}

impl Translator {
    pub fn new(internal: Ipv4Addr, external: Ipv4Addr, mtu: u16) -> Translator {
        Translator {
            internal,
            external,
            mtu,
        }
    }

    /// Empty when the packet must be dropped.
    pub fn outgoing(&self, mut packet: Vec<u8>) -> Vec<Vec<u8>> {
        let Some(header) = prepare(&mut packet) else {
            return Vec::new();
        };
        if !ip_header_valid(&packet, header.header_len) || header.source != self.internal {
            return Vec::new();
        }
        change_address(&mut packet, 12, self.internal, self.external);
        if header.first_fragment() {
            match header.protocol {
                TCP => {
                    update_transport_checksum(
                        &mut packet,
                        header.header_len,
                        TCP,
                        self.internal,
                        self.external,
                    );
                    self.lower_syn_mss(&mut packet, header.header_len);
                }
                UDP => update_transport_checksum(
                    &mut packet,
                    header.header_len,
                    UDP,
                    self.internal,
                    self.external,
                ),
                ICMP => {
                    translate_icmp_quote(&mut packet, &header, self.internal, self.external, false)
                }
                _ => {}
            }
        }
        self.split_outgoing(packet, header)
    }

    pub fn incoming(&self, mut packet: Vec<u8>) -> Option<Vec<u8>> {
        let header = prepare(&mut packet)?;
        if !ip_header_valid(&packet, header.header_len) || header.destination != self.external {
            return None;
        }
        change_address(&mut packet, 16, self.external, self.internal);
        if header.first_fragment() {
            match header.protocol {
                TCP => {
                    update_transport_checksum(
                        &mut packet,
                        header.header_len,
                        TCP,
                        self.external,
                        self.internal,
                    );
                    self.lower_syn_mss(&mut packet, header.header_len);
                }
                UDP => update_transport_checksum(
                    &mut packet,
                    header.header_len,
                    UDP,
                    self.external,
                    self.internal,
                ),
                ICMP => {
                    translate_icmp_quote(&mut packet, &header, self.external, self.internal, true)
                }
                _ => {}
            }
        }
        Some(packet)
    }

    fn lower_syn_mss(&self, packet: &mut [u8], header_len: usize) {
        let payload = &mut packet[header_len..];
        if payload.len() < 20 || payload[13] & 0x02 == 0 {
            return;
        }
        let tcp_header_len = usize::from(payload[12] >> 4) * 4;
        if tcp_header_len < 20 {
            return;
        }
        let options_end = tcp_header_len.min(payload.len());
        let limit = self.mtu.saturating_sub(40);
        let mut i = 20;
        while i < options_end {
            let kind = payload[i];
            if kind == 0 {
                break;
            }
            if kind == 1 {
                i += 1;
                continue;
            }
            let Some(&len) = payload.get(i + 1) else {
                break;
            };
            let len = usize::from(len);
            if len < 2 || i + len > options_end {
                break;
            }
            if kind == 2 && len == 4 {
                let old = read_u16(payload, i + 2);
                if old > limit {
                    write_u16(payload, i + 2, limit);
                    let checksum = read_u16(payload, 16);
                    // At an odd position the value straddles two checksum words,
                    // which swaps its bytes in the sum.
                    let (old, new) = if i % 2 == 0 {
                        (old, limit)
                    } else {
                        (old.swap_bytes(), limit.swap_bytes())
                    };
                    write_u16(payload, 16, update_checksum_word(checksum, old, new));
                }
            }
            i += len;
        }
    }

    fn split_outgoing(&self, packet: Vec<u8>, header: IpHeader) -> Vec<Vec<u8>> {
        let mtu = usize::from(self.mtu);
        if packet.len() <= mtu {
            return vec![packet];
        }
        if header.fragment & DONT_FRAGMENT != 0 {
            return Vec::new();
        }
        let full_header_len = header.header_len;
        if mtu < full_header_len + FRAGMENT_UNIT {
            return Vec::new();
        }
        let old_header = &packet[..full_header_len];
        let payload = &packet[full_header_len..];
        let later_options = copied_options(&old_header[20..]);
        let later_header_len = 20 + later_options.len();
        let original_offset = header.offset_units();
        let original_mf = header.fragment & MORE_FRAGMENTS != 0;
        let mut fragments = Vec::new();
        let mut pos = 0usize;

        while pos < payload.len() {
            let first = pos == 0;
            let keep_full_options = first;
            let header_len = if keep_full_options {
                full_header_len
            } else {
                later_header_len
            };
            if mtu < header_len + FRAGMENT_UNIT {
                return Vec::new();
            }
            let capacity = mtu - header_len;
            let remaining = payload.len() - pos;
            let chunk_len = if remaining <= capacity {
                remaining
            } else {
                (capacity / FRAGMENT_UNIT) * FRAGMENT_UNIT
            };
            if chunk_len == 0 {
                return Vec::new();
            }
            let offset = match original_offset.checked_add(pos / FRAGMENT_UNIT) {
                Some(offset) if offset <= usize::from(FRAGMENT_OFFSET_MASK) => offset as u16,
                _ => return Vec::new(),
            };
            let has_more = pos + chunk_len < payload.len();
            let mf = original_mf || has_more;
            let mut new_header = Vec::with_capacity(header_len);
            new_header.extend_from_slice(&old_header[..20]);
            new_header[0] = 0x40 | (header_len / 4) as u8;
            let total = (header_len + chunk_len) as u16;
            new_header[2..4].copy_from_slice(&total.to_be_bytes());
            let fragment_field =
                (header.fragment & 0x8000) | if mf { MORE_FRAGMENTS } else { 0 } | offset;
            new_header[6..8].copy_from_slice(&fragment_field.to_be_bytes());
            if keep_full_options {
                new_header.extend_from_slice(&old_header[20..]);
            } else {
                new_header.extend_from_slice(&later_options);
            }
            rechecksum_header(old_header, &mut new_header);
            new_header.extend_from_slice(&payload[pos..pos + chunk_len]);
            fragments.push(new_header);
            pos += chunk_len;
        }
        fragments
    }
}

/// The IPv4 source, `None` for anything else or a malformed header.
pub fn ipv4_source(packet: &[u8]) -> Option<Ipv4Addr> {
    parse_ipv4(packet).map(|header| header.source)
}

fn prepare(packet: &mut Vec<u8>) -> Option<IpHeader> {
    let header = parse_ipv4(packet)?;
    packet.truncate(header.total_len);
    Some(header)
}

fn parse_ipv4(packet: &[u8]) -> Option<IpHeader> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || header_len > packet.len() {
        return None;
    }
    let total_len = usize::from(read_u16(packet, 2));
    if total_len < header_len || total_len > packet.len() {
        return None;
    }
    validate_options(&packet[20..header_len])?;
    let fragment = read_u16(packet, 6);
    let protocol = packet[9];
    let payload_len = total_len - header_len;
    let offset = usize::from(fragment & FRAGMENT_OFFSET_MASK) * FRAGMENT_UNIT;
    if offset + payload_len > usize::from(u16::MAX) {
        return None;
    }
    Some(IpHeader {
        header_len,
        total_len,
        fragment,
        protocol,
        source: read_address(packet, 12),
        destination: read_address(packet, 16),
    })
}

fn validate_options(options: &[u8]) -> Option<()> {
    let mut i = 0;
    while i < options.len() {
        let kind = options[i];
        if kind == 0 {
            return Some(());
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        let len = usize::from(*options.get(i + 1)?);
        if len < 2 || i + len > options.len() {
            return None;
        }
        i += len;
    }
    Some(())
}

fn copied_options(options: &[u8]) -> Vec<u8> {
    let mut copied = Vec::new();
    let mut i = 0;
    while i < options.len() {
        let kind = options[i];
        match kind {
            0 => break,
            1 => i += 1,
            _ => {
                let len = usize::from(options[i + 1]);
                if len < 2 || i + len > options.len() {
                    break;
                }
                if kind & 0x80 != 0 {
                    copied.extend_from_slice(&options[i..i + len]);
                }
                i += len;
            }
        }
    }
    while copied.len() % 4 != 0 {
        copied.push(0);
    }
    copied
}

fn read_u16(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([buf[at], buf[at + 1]])
}

fn write_u16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_be_bytes());
}

fn read_address(buf: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::new(buf[at], buf[at + 1], buf[at + 2], buf[at + 3])
}

fn write_address(buf: &mut [u8], at: usize, address: Ipv4Addr) {
    buf[at..at + 4].copy_from_slice(&address.octets());
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fn ones_sum(data: &[u8]) -> u16 {
    let (chunks, remainder) = data.as_chunks::<2>();
    let mut sum = 0u32;
    for pair in chunks {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    if let Some(&byte) = remainder.first() {
        sum += u32::from(byte) << 8;
    }
    fold(sum)
}

fn ip_header_valid(packet: &[u8], header_len: usize) -> bool {
    ones_sum(&packet[..header_len]) == 0xffff
}

fn update_checksum_word(checksum: u16, old: u16, new: u16) -> u16 {
    if old == new {
        return checksum;
    }
    let sum = u32::from(!checksum) + u32::from(!old) + u32::from(new);
    !fold(sum)
}

fn update_checksum_address(checksum: u16, old: Ipv4Addr, new: Ipv4Addr) -> u16 {
    let old = u32::from_be_bytes(old.octets());
    let new = u32::from_be_bytes(new.octets());
    let checksum = update_checksum_word(checksum, (old >> 16) as u16, (new >> 16) as u16);
    update_checksum_word(checksum, old as u16, new as u16)
}

fn change_address(buf: &mut [u8], at: usize, old: Ipv4Addr, new: Ipv4Addr) {
    let checksum = read_u16(buf, 10);
    let checksum = update_checksum_address(checksum, old, new);
    write_address(buf, at, new);
    write_u16(buf, 10, checksum);
}

fn update_transport_checksum(
    packet: &mut [u8],
    header_len: usize,
    protocol: u8,
    old_addr: Ipv4Addr,
    new_addr: Ipv4Addr,
) {
    let payload_len = packet.len() - header_len;
    match protocol {
        TCP => {
            if payload_len < 18 {
                return;
            }
            let at = header_len + 16;
            let checksum = read_u16(packet, at);
            let checksum = update_checksum_address(checksum, old_addr, new_addr);
            write_u16(packet, at, checksum);
        }
        UDP => {
            if payload_len < 8 {
                return;
            }
            let at = header_len + 6;
            let checksum = read_u16(packet, at);
            if checksum == 0 {
                return;
            }
            let mut checksum = update_checksum_address(checksum, old_addr, new_addr);
            if checksum == 0 {
                checksum = 0xffff;
            }
            write_u16(packet, at, checksum);
        }
        _ => {}
    }
}

fn change_icmp_word(packet: &mut [u8], at: usize, new: u16, icmp_checksum: &mut u16) {
    let old = read_u16(packet, at);
    if old == new {
        return;
    }
    write_u16(packet, at, new);
    *icmp_checksum = update_checksum_word(*icmp_checksum, old, new);
}

fn translate_icmp_quote(
    packet: &mut [u8],
    header: &IpHeader,
    old_addr: Ipv4Addr,
    new_addr: Ipv4Addr,
    incoming: bool,
) {
    let payload_start = header.header_len;
    if packet.len() < payload_start + 8 {
        return;
    }
    let kind = packet[payload_start];
    if !matches!(kind, 3 | 4 | 5 | 11 | 12) {
        return;
    }
    let quote_start = payload_start + 8;
    let quote_avail = packet.len() - quote_start;
    let addr_offset = if incoming { 12 } else { 16 };
    let needed = addr_offset + 4;
    if quote_avail < needed {
        return;
    }
    let quote_version_ihl = packet[quote_start];
    if quote_version_ihl >> 4 != 4 {
        return;
    }
    let quote_header_len = usize::from(quote_version_ihl & 0x0f) * 4;
    if quote_header_len < 20 {
        return;
    }
    if read_address(packet, quote_start + addr_offset) != old_addr {
        return;
    }
    let quote_fragment = read_u16(packet, quote_start + 6);
    let quote_protocol = packet[quote_start + 9];
    let old_ip_checksum = read_u16(packet, quote_start + 10);
    let new_ip_checksum = update_checksum_address(old_ip_checksum, old_addr, new_addr);
    let mut icmp_checksum = read_u16(packet, payload_start + 2);
    let octets = new_addr.octets();
    change_icmp_word(
        packet,
        quote_start + addr_offset,
        u16::from_be_bytes([octets[0], octets[1]]),
        &mut icmp_checksum,
    );
    change_icmp_word(
        packet,
        quote_start + addr_offset + 2,
        u16::from_be_bytes([octets[2], octets[3]]),
        &mut icmp_checksum,
    );
    change_icmp_word(
        packet,
        quote_start + 10,
        new_ip_checksum,
        &mut icmp_checksum,
    );
    let quote_first_fragment = quote_fragment & FRAGMENT_OFFSET_MASK == 0;
    let transport_offset = match quote_protocol {
        TCP => 16usize,
        UDP => 6usize,
        _ => usize::MAX,
    };
    if quote_first_fragment && transport_offset != usize::MAX {
        if let Some(at) = quote_start
            .checked_add(quote_header_len)
            .and_then(|start| start.checked_add(transport_offset))
        {
            if at.checked_add(2).is_some_and(|end| end <= packet.len()) {
                let old = read_u16(packet, at);
                if !(quote_protocol == UDP && old == 0) {
                    let mut new = update_checksum_address(old, old_addr, new_addr);
                    if quote_protocol == UDP && new == 0 {
                        new = 0xffff;
                    }
                    change_icmp_word(packet, at, new, &mut icmp_checksum);
                }
            }
        }
    }
    write_u16(packet, payload_start + 2, icmp_checksum);
}

fn rechecksum_header(old: &[u8], new: &mut [u8]) {
    let mut checksum = read_u16(old, 10);
    let max_len = old.len().max(new.len());
    let mut at = 0;
    while at < max_len {
        if at != 10 {
            let old_word = if at + 2 <= old.len() {
                read_u16(old, at)
            } else {
                0
            };
            let new_word = if at + 2 <= new.len() {
                read_u16(new, at)
            } else {
                0
            };
            checksum = update_checksum_word(checksum, old_word, new_word);
        }
        at += 2;
    }
    write_u16(new, 10, checksum);
}

#[cfg(test)]
mod tests {
    use super::{ipv4_source, Translator};
    use std::net::Ipv4Addr;

    const INTERNAL: Ipv4Addr = Ipv4Addr::new(10, 77, 1, 2);
    const EXTERNAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
    const REMOTE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
    const MTU: u16 = 1380;

    const TCP: u8 = 6;
    const UDP: u8 = 17;
    const ICMP: u8 = 1;

    fn checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in data.chunks(2) {
            let word = match pair {
                [a, b] => u16::from_be_bytes([*a, *b]),
                [a] => u16::from_be_bytes([*a, 0]),
                _ => unreachable!(),
            };
            sum += u32::from(word);
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn header_len(packet: &[u8]) -> usize {
        usize::from(packet[0] & 0x0f) * 4
    }

    fn ipv4_total(packet: &[u8]) -> usize {
        usize::from(u16::from_be_bytes([packet[2], packet[3]]))
    }

    fn ipv4_id(packet: &[u8]) -> u16 {
        u16::from_be_bytes([packet[4], packet[5]])
    }

    fn flags_frag(packet: &[u8]) -> u16 {
        u16::from_be_bytes([packet[6], packet[7]])
    }

    fn ipv4_src(packet: &[u8]) -> Ipv4Addr {
        Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15])
    }

    fn ipv4_dst(packet: &[u8]) -> Ipv4Addr {
        Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19])
    }

    fn assert_valid_ipv4(packet: &[u8]) {
        assert!(packet.len() >= 20, "packet too short");
        assert_eq!(packet[0] >> 4, 4, "not IPv4");
        let h = header_len(packet);
        assert!(h >= 20 && h <= packet.len(), "bad IHL");
        assert_eq!(
            ipv4_total(packet),
            packet.len(),
            "total length mismatches buffer"
        );
        assert_eq!(checksum(&packet[..h]), 0, "invalid IPv4 header checksum");
    }

    fn ip_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        protocol: u8,
        id: u16,
        frag: u16,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let header_len = 20 + options.len();
        let total = header_len + payload.len();
        assert!(total <= u16::MAX as usize);
        let mut packet = vec![0u8; total];
        packet[0] = 0x40 | (header_len / 4) as u8;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&id.to_be_bytes());
        packet[6..8].copy_from_slice(&frag.to_be_bytes());
        packet[8] = 64;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        packet[20..header_len].copy_from_slice(options);
        packet[header_len..].copy_from_slice(payload);
        let sum = checksum(&packet[..header_len]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    fn raw_transport_checksum(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, segment: &[u8]) -> u16 {
        let mut data = Vec::with_capacity(12 + segment.len());
        data.extend_from_slice(&src.octets());
        data.extend_from_slice(&dst.octets());
        data.push(0);
        data.push(protocol);
        data.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        data.extend_from_slice(segment);
        checksum(&data)
    }

    fn tcp_segment(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        flags: u8,
        options: &[u8],
        data: &[u8],
    ) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let header_len = 20 + options.len();
        let mut segment = vec![0u8; header_len + data.len()];
        segment[0..2].copy_from_slice(&44444u16.to_be_bytes());
        segment[2..4].copy_from_slice(&443u16.to_be_bytes());
        segment[4..8].copy_from_slice(&1u32.to_be_bytes());
        segment[8..12].copy_from_slice(&2u32.to_be_bytes());
        segment[12] = ((header_len / 4) as u8) << 4;
        segment[13] = flags;
        segment[14..16].copy_from_slice(&0x4000u16.to_be_bytes());
        segment[18..20].copy_from_slice(&0u16.to_be_bytes());
        segment[20..header_len].copy_from_slice(options);
        segment[header_len..].copy_from_slice(data);
        let sum = raw_transport_checksum(src, dst, TCP, &segment);
        segment[16..18].copy_from_slice(&sum.to_be_bytes());
        segment
    }

    fn udp_segment(src: Ipv4Addr, dst: Ipv4Addr, data: &[u8], checksum_on: bool) -> Vec<u8> {
        let mut segment = vec![0u8; 8 + data.len()];
        segment[0..2].copy_from_slice(&55555u16.to_be_bytes());
        segment[2..4].copy_from_slice(&53u16.to_be_bytes());
        segment[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
        segment[8..].copy_from_slice(data);
        if checksum_on {
            let sum = raw_transport_checksum(src, dst, UDP, &segment);
            let sum = if sum == 0 { 0xffff } else { sum };
            segment[6..8].copy_from_slice(&sum.to_be_bytes());
        }
        segment
    }

    fn tcp_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        id: u16,
        flags: u8,
        tcp_options: &[u8],
        data: &[u8],
    ) -> Vec<u8> {
        let segment = tcp_segment(src, dst, flags, tcp_options, data);
        ip_packet(src, dst, TCP, id, 0, &[], &segment)
    }

    fn udp_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        id: u16,
        data: &[u8],
        checksum_on: bool,
    ) -> Vec<u8> {
        let segment = udp_segment(src, dst, data, checksum_on);
        ip_packet(src, dst, UDP, id, 0, &[], &segment)
    }

    fn icmp_echo_message(kind: u8, id: u16, data: &[u8]) -> Vec<u8> {
        let mut message = vec![0u8; 8 + data.len()];
        message[0] = kind;
        message[4..6].copy_from_slice(&id.to_be_bytes());
        message[6..8].copy_from_slice(&1u16.to_be_bytes());
        message[8..].copy_from_slice(data);
        let sum = checksum(&message);
        message[2..4].copy_from_slice(&sum.to_be_bytes());
        message
    }

    fn icmp_error_message(kind: u8, quote: &[u8]) -> Vec<u8> {
        let mut message = vec![0u8; 8 + quote.len()];
        message[0] = kind;
        message[8..].copy_from_slice(quote);
        let sum = checksum(&message);
        message[2..4].copy_from_slice(&sum.to_be_bytes());
        message
    }

    fn icmp_echo_packet(src: Ipv4Addr, dst: Ipv4Addr, id: u16, kind: u8, data: &[u8]) -> Vec<u8> {
        ip_packet(
            src,
            dst,
            ICMP,
            id,
            0,
            &[],
            &icmp_echo_message(kind, 7, data),
        )
    }

    fn icmp_error_packet(src: Ipv4Addr, dst: Ipv4Addr, id: u16, kind: u8, quote: &[u8]) -> Vec<u8> {
        ip_packet(src, dst, ICMP, id, 0, &[], &icmp_error_message(kind, quote))
    }

    fn recompute_transport(packet: &[u8]) -> Option<u16> {
        let h = header_len(packet);
        let src = ipv4_src(packet);
        let dst = ipv4_dst(packet);
        let protocol = packet[9];
        let mut segment = packet[h..].to_vec();
        let at = match protocol {
            TCP => 16,
            UDP => 6,
            _ => return None,
        };
        if segment.len() < at + 2 {
            return None;
        }
        segment[at..at + 2].fill(0);
        let sum = raw_transport_checksum(src, dst, protocol, &segment);
        Some(if protocol == UDP && sum == 0 {
            0xffff
        } else {
            sum
        })
    }

    fn assert_checksums_valid(packet: &[u8]) {
        assert_valid_ipv4(packet);
        let h = header_len(packet);
        if packet[9] == TCP || (packet[9] == UDP && packet[h + 6..h + 8] != [0, 0]) {
            let stored = match packet[9] {
                TCP => u16::from_be_bytes([packet[h + 16], packet[h + 17]]),
                UDP => u16::from_be_bytes([packet[h + 6], packet[h + 7]]),
                _ => unreachable!(),
            };
            assert_eq!(
                stored,
                recompute_transport(packet).expect("transport checksum"),
                "transport checksum mismatch"
            );
        }
        if packet[9] == ICMP {
            assert_eq!(checksum(&packet[h..]), 0, "ICMP checksum mismatch");
        }
    }

    fn rewrite_frag(packet: &mut [u8], frag: u16) {
        packet[6..8].copy_from_slice(&frag.to_be_bytes());
        let h = header_len(packet);
        packet[10..12].fill(0);
        let sum = checksum(&packet[..h]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
    }

    #[test]
    fn a_round_trip_restores_the_packet() {
        let translator = Translator::new(INTERNAL, EXTERNAL, MTU);

        let tcp_out = tcp_packet(INTERNAL, REMOTE, 1, 0x10, &[], b"hello");
        let out = translator.outgoing(tcp_out.clone());
        assert_eq!(out.len(), 1);
        assert_eq!(ipv4_src(&out[0]), EXTERNAL);
        assert_eq!(ipv4_dst(&out[0]), REMOTE);
        assert_eq!(&out[0][40..], &tcp_out[40..]);
        assert_checksums_valid(&out[0]);

        let tcp_in = tcp_packet(REMOTE, EXTERNAL, 2, 0x10, &[], b"world");
        let inc = translator.incoming(tcp_in.clone()).expect("incoming tcp");
        assert_eq!(ipv4_src(&inc), REMOTE);
        assert_eq!(ipv4_dst(&inc), INTERNAL);
        assert_eq!(&inc[40..], &tcp_in[40..]);
        assert_checksums_valid(&inc);

        let udp_out = udp_packet(INTERNAL, REMOTE, 3, b"udp payload", true);
        let out = translator.outgoing(udp_out.clone());
        assert_eq!(out.len(), 1);
        assert_eq!(ipv4_src(&out[0]), EXTERNAL);
        assert_eq!(&out[0][28..], &udp_out[28..]);
        assert_checksums_valid(&out[0]);

        let udp_in = udp_packet(REMOTE, EXTERNAL, 4, b"udp reply", true);
        let inc = translator.incoming(udp_in.clone()).expect("incoming udp");
        assert_eq!(ipv4_dst(&inc), INTERNAL);
        assert_eq!(&inc[28..], &udp_in[28..]);
        assert_checksums_valid(&inc);

        let echo_out = icmp_echo_packet(INTERNAL, REMOTE, 5, 8, b"ping data");
        let out = translator.outgoing(echo_out.clone());
        assert_eq!(out.len(), 1);
        assert_eq!(ipv4_src(&out[0]), EXTERNAL);
        assert_eq!(
            &out[0][header_len(&out[0])..],
            &echo_out[header_len(&echo_out)..]
        );
        assert_checksums_valid(&out[0]);

        let echo_in = icmp_echo_packet(REMOTE, EXTERNAL, 6, 0, b"pong data");
        let inc = translator.incoming(echo_in.clone()).expect("incoming echo");
        assert_eq!(ipv4_dst(&inc), INTERNAL);
        assert_eq!(&inc[header_len(&inc)..], &echo_in[header_len(&echo_in)..]);
        assert_checksums_valid(&inc);
    }

    #[test]
    fn udp_without_a_checksum_stays_without() {
        let translator = Translator::new(INTERNAL, EXTERNAL, MTU);
        let packet = udp_packet(INTERNAL, REMOTE, 10, b"no checksum", false);
        let out = translator.outgoing(packet);
        assert_eq!(out.len(), 1);
        assert_eq!(ipv4_src(&out[0]), EXTERNAL);
        assert_eq!(
            &out[0][header_len(&out[0]) + 6..header_len(&out[0]) + 8],
            &[0, 0]
        );
        assert_valid_ipv4(&out[0]);

        let packet = udp_packet(REMOTE, EXTERNAL, 11, b"no checksum back", false);
        let inc = translator.incoming(packet).expect("incoming udp zero");
        assert_eq!(ipv4_dst(&inc), INTERNAL);
        assert_eq!(&inc[header_len(&inc) + 6..header_len(&inc) + 8], &[0, 0]);
        assert_valid_ipv4(&inc);
    }

    #[test]
    fn a_computed_udp_checksum_of_zero_is_written_as_ffff() {
        let translator = Translator::new(INTERNAL, EXTERNAL, MTU);
        let mut payload = [0u8, 0u8];
        let mut found = None;
        for value in 0u16..=u16::MAX {
            let bytes = value.to_be_bytes();
            let segment = udp_segment(INTERNAL, REMOTE, &bytes, false);
            let expected = raw_transport_checksum(EXTERNAL, REMOTE, UDP, &segment);
            if expected == 0 {
                let input_checksum = raw_transport_checksum(INTERNAL, REMOTE, UDP, &segment);
                if input_checksum != 0 {
                    payload = bytes;
                    found = Some(());
                    break;
                }
            }
        }
        assert!(found.is_some(), "could not craft a zero checksum");
        let packet = udp_packet(INTERNAL, REMOTE, 12, &payload, true);
        let out = translator.outgoing(packet);
        assert_eq!(out.len(), 1);
        let h = header_len(&out[0]);
        assert_eq!(&out[0][h + 6..h + 8], &[0xff, 0xff]);
        assert_valid_ipv4(&out[0]);
    }

    #[test]
    fn later_fragments_change_only_the_ip_header() {
        let translator = Translator::new(INTERNAL, EXTERNAL, MTU);
        let payload = [0x02, 0x04, 0x05, 0xb4, 0xde, 0xad, 0xbe, 0xef];
        let packet = ip_packet(INTERNAL, REMOTE, TCP, 0x4321, 0x2003, &[], &payload);
        let out = translator.outgoing(packet.clone());
        assert_eq!(out.len(), 1);
        assert_eq!(ipv4_src(&out[0]), EXTERNAL);
        assert_eq!(flags_frag(&out[0]), 0x2003);
        assert_eq!(&out[0][20..], &payload);
        assert_eq!(&out[0][20..], &packet[20..]);
        assert_valid_ipv4(&out[0]);

        let packet = ip_packet(REMOTE, EXTERNAL, UDP, 0x4322, 0x0002, &[], &payload);
        let inc = translator.incoming(packet.clone()).expect("later fragment");
        assert_eq!(ipv4_dst(&inc), INTERNAL);
        assert_eq!(flags_frag(&inc), 0x0002);
        assert_eq!(&inc[20..], &payload);
        assert_eq!(&inc[20..], &packet[20..]);
        assert_valid_ipv4(&inc);

        let icmp_fragment = ip_packet(INTERNAL, REMOTE, ICMP, 0x4323, 0x2001, &[], &payload);
        let out = translator.outgoing(icmp_fragment);
        assert_eq!(out.len(), 1);
        assert_eq!(ipv4_src(&out[0]), EXTERNAL);
        assert_eq!(&out[0][20..], &payload);
        assert_valid_ipv4(&out[0]);
    }

    #[test]
    fn syn_mss_is_lowered_never_raised() {
        let translator = Translator::new(INTERNAL, EXTERNAL, 1280);
        let limit = 1240u16;
        let mss = |value: u16, tail: &[u8]| -> Vec<u8> {
            let mut options = vec![2, 4, (value >> 8) as u8, value as u8];
            options.extend_from_slice(tail);
            assert_eq!(options.len() % 4, 0);
            options
        };

        let syn = tcp_packet(INTERNAL, REMOTE, 20, 0x02, &mss(1460, &[4, 2, 1, 1]), &[]);
        let out = translator.outgoing(syn);
        assert_eq!(out.len(), 1);
        let h = header_len(&out[0]);
        assert_eq!(&out[0][h + 20..h + 24], &[2, 4, 0x04, 0xd8]);
        assert_eq!(&out[0][h + 24..h + 28], &[4, 2, 1, 1]);
        assert_checksums_valid(&out[0]);

        let syn_ack = tcp_packet(REMOTE, EXTERNAL, 21, 0x12, &mss(1380, &[]), &[]);
        let inc = translator.incoming(syn_ack).expect("incoming syn-ack");
        let h = header_len(&inc);
        assert_eq!(
            &inc[h + 20..h + 24],
            &[2, 4, (limit >> 8) as u8, limit as u8]
        );
        assert_checksums_valid(&inc);

        let low = tcp_packet(INTERNAL, REMOTE, 22, 0x02, &mss(1000, &[]), &[]);
        let out = translator.outgoing(low);
        assert_eq!(
            &out[0][header_len(&out[0]) + 20..header_len(&out[0]) + 24],
            &[2, 4, 0x03, 0xe8]
        );
        assert_checksums_valid(&out[0]);

        let no_mss = tcp_packet(INTERNAL, REMOTE, 23, 0x02, &[4, 2, 1, 1], &[]);
        let out = translator.outgoing(no_mss);
        let h = header_len(&out[0]);
        assert_eq!(&out[0][h + 20..h + 24], &[4, 2, 1, 1]);
        assert_checksums_valid(&out[0]);

        let not_syn = tcp_packet(INTERNAL, REMOTE, 24, 0x10, &mss(1460, &[]), &[]);
        let out = translator.outgoing(not_syn);
        assert_eq!(
            &out[0][header_len(&out[0]) + 20..header_len(&out[0]) + 24],
            &[2, 4, 0x05, 0xb4]
        );
        assert_checksums_valid(&out[0]);

        // Padding first puts the value across two checksum words.
        let padded = tcp_packet(
            INTERNAL,
            REMOTE,
            26,
            0x02,
            &[1, 2, 4, 0x05, 0xb4, 1, 1, 1],
            &[],
        );
        let out = translator.outgoing(padded);
        assert_eq!(&out[0][41..45], &[2, 4, 0x04, 0xd8]);
        assert_checksums_valid(&out[0]);

        let malformed = tcp_packet(INTERNAL, REMOTE, 25, 0x02, &[2, 1, 0, 0], &[]);
        let out = translator.outgoing(malformed);
        assert_eq!(out.len(), 1);
        assert_checksums_valid(&out[0]);
    }

    #[test]
    fn an_icmp_error_finds_its_socket() {
        let translator = Translator::new(INTERNAL, EXTERNAL, MTU);
        let inner_data = b"a quoted udp payload that is longer than the quote";
        let inner = udp_packet(EXTERNAL, REMOTE, 0x1111, inner_data, true);
        let expected_inner = udp_packet(INTERNAL, REMOTE, 0x1111, inner_data, true);
        let quote_len = 28;
        let outer = icmp_error_packet(REMOTE, EXTERNAL, 0x2222, 3, &inner[..quote_len]);
        let out = translator.incoming(outer.clone()).expect("icmp error");
        assert_eq!(ipv4_src(&out), REMOTE);
        assert_eq!(ipv4_dst(&out), INTERNAL);
        assert_valid_ipv4(&out);
        let h = header_len(&out);
        assert_eq!(checksum(&out[h..]), 0, "outer ICMP checksum invalid");
        let quote = &out[h + 8..];
        assert_eq!(quote.len(), quote_len);
        assert_eq!(ipv4_src(quote), INTERNAL);
        assert_eq!(checksum(&quote[..20]), 0, "quoted IPv4 checksum invalid");
        let expected_h = header_len(&expected_inner);
        assert_eq!(
            &quote[26..28],
            &expected_inner[expected_h + 6..expected_h + 8]
        );

        // A quote cut before the UDP checksum still gets its source fixed.
        for cut in [20usize, 24, 27] {
            let outer = icmp_error_packet(REMOTE, EXTERNAL, 0x2223, 3, &inner[..cut]);
            let out = translator
                .incoming(outer)
                .unwrap_or_else(|| panic!("cut {cut} was dropped"));
            assert_valid_ipv4(&out);
            let h = header_len(&out);
            assert_eq!(checksum(&out[h..]), 0, "outer ICMP checksum invalid");
            assert_eq!(ipv4_src(&out[h + 8..]), INTERNAL);
            assert_eq!(checksum(&out[h + 8..h + 28]), 0);
        }

        // A quote whose source is not ours is left alone.
        let other = udp_packet(REMOTE, EXTERNAL, 1, b"other", true);
        let outer = icmp_error_packet(REMOTE, EXTERNAL, 0x2224, 3, &other[..28]);
        let out = translator.incoming(outer.clone()).expect("other quote");
        let h = header_len(&out);
        assert_eq!(&out[h..], &outer[header_len(&outer)..]);
        assert_eq!(ipv4_dst(&out), INTERNAL);
        assert_valid_ipv4(&out);
    }

    #[test]
    fn outbound_icmp_errors_translate_the_quote_back() {
        let translator = Translator::new(INTERNAL, EXTERNAL, MTU);
        let inner = udp_packet(REMOTE, INTERNAL, 0x3333, b"quoted reply data", true);
        let expected_inner = udp_packet(REMOTE, EXTERNAL, 0x3333, b"quoted reply data", true);
        let outer = icmp_error_packet(INTERNAL, REMOTE, 0x4444, 11, &inner[..28]);
        let out = translator.outgoing(outer);
        assert_eq!(out.len(), 1);
        let packet = &out[0];
        assert_eq!(ipv4_src(packet), EXTERNAL);
        assert_eq!(ipv4_dst(packet), REMOTE);
        assert_valid_ipv4(packet);
        let h = header_len(packet);
        assert_eq!(checksum(&packet[h..]), 0, "outer ICMP checksum invalid");
        let quote = &packet[h + 8..];
        assert_eq!(ipv4_dst(quote), EXTERNAL);
        assert_eq!(checksum(&quote[..20]), 0, "quoted IPv4 checksum invalid");
        let expected_h = header_len(&expected_inner);
        assert_eq!(
            &quote[26..28],
            &expected_inner[expected_h + 6..expected_h + 8]
        );

        // A quoted packet that is not ours is left alone.
        let other = udp_packet(REMOTE, REMOTE, 1, b"other", true);
        let outer = icmp_error_packet(INTERNAL, REMOTE, 0x4445, 11, &other[..28]);
        let out = translator.outgoing(outer.clone());
        let h = header_len(&out[0]);
        assert_eq!(&out[0][h..], &outer[header_len(&outer)..]);
    }

    #[test]
    fn a_large_udp_packet_is_split_and_reassembles() {
        let data: Vec<u8> = (0..1500u32).map(|i| (i % 251) as u8).collect();
        for mtu in [1280u16, 1420] {
            let translator = Translator::new(INTERNAL, EXTERNAL, mtu);
            let original = udp_packet(INTERNAL, REMOTE, 0x5555, &data, true);
            let original_payload = original[20..].to_vec();
            let fragments = translator.outgoing(original);
            assert!(fragments.len() >= 2, "packet was not split");

            let mut assembled = Vec::new();
            let mut expected_offset = 0usize;
            for (i, fragment) in fragments.iter().enumerate() {
                assert_valid_ipv4(fragment);
                assert!(fragment.len() <= mtu as usize, "fragment exceeds MTU");
                assert_eq!(ipv4_src(fragment), EXTERNAL);
                assert_eq!(ipv4_dst(fragment), REMOTE);
                assert_eq!(ipv4_id(fragment), 0x5555);
                let frag = flags_frag(fragment);
                let offset = usize::from(frag & 0x1fff) * 8;
                assert_eq!(offset, expected_offset);
                let last = i + 1 == fragments.len();
                assert_eq!(frag & 0x2000 == 0, last);
                let payload = &fragment[header_len(fragment)..];
                if !last {
                    assert_eq!(payload.len() % 8, 0, "non-last payload not multiple of 8");
                }
                expected_offset += payload.len();
                assembled.extend_from_slice(payload);
            }
            assert_eq!(assembled.len(), original_payload.len());
            // The original UDP header differs only in the checksum field.
            let h = header_len(&udp_packet(INTERNAL, REMOTE, 1, &data, true));
            assert_eq!(&assembled[..h - 20], &original_payload[..h - 20]);
            assert_eq!(&assembled[h - 20 + 8..], &original_payload[h - 20 + 8..]);
            let mut segment = assembled.clone();
            segment[6..8].fill(0);
            let mut sum = raw_transport_checksum(EXTERNAL, REMOTE, UDP, &segment);
            if sum == 0 {
                sum = 0xffff;
            }
            assert_eq!(&assembled[6..8], &sum.to_be_bytes());
        }
    }

    #[test]
    fn ip_options_are_kept_and_split_with_copied_options_only() {
        let translator = Translator::new(INTERNAL, EXTERNAL, 1280);
        // Copied (0x85) 3-byte option, a non-copied 4-byte option, and padding.
        let options = [0x85, 3, 1, 7, 4, 0, 0, 0];
        let data: Vec<u8> = (0..1400u32).map(|i| (i % 251) as u8).collect();
        let payload = udp_segment(INTERNAL, REMOTE, &data, true);
        let original = ip_packet(INTERNAL, REMOTE, UDP, 0x6666, 0, &options, &payload);
        let fragments = translator.outgoing(original);
        assert!(fragments.len() >= 2);
        let first_h = header_len(&fragments[0]);
        assert_eq!(first_h, 28, "first fragment should keep all options");
        assert_eq!(&fragments[0][20..28], &options);
        for fragment in &fragments[1..] {
            assert_valid_ipv4(fragment);
            assert!(fragment.len() <= 1280);
            let h = header_len(fragment);
            assert_eq!(h, 24, "later fragments keep only copied options");
            assert_eq!(&fragment[20..24], &[0x85, 3, 1, 0]);
        }
        assert_valid_ipv4(&fragments[0]);
        let mut assembled = Vec::new();
        for fragment in &fragments {
            assembled.extend_from_slice(&fragment[header_len(fragment)..]);
        }
        assert_eq!(assembled.len(), payload.len());
        assert_eq!(&assembled[8..], &payload[8..]);
        let stored = u16::from_be_bytes([assembled[6], assembled[7]]);
        let mut segment = assembled;
        segment[6..8].fill(0);
        let mut expected = raw_transport_checksum(EXTERNAL, REMOTE, UDP, &segment);
        if expected == 0 {
            expected = 0xffff;
        }
        assert_eq!(stored, expected);
    }

    #[test]
    fn dont_fragment_packets_over_the_mtu_are_dropped() {
        let translator = Translator::new(INTERNAL, EXTERNAL, 1280);
        let data = vec![0x77u8; 1400];
        let mut packet = udp_packet(INTERNAL, REMOTE, 0x7777, &data, true);
        rewrite_frag(&mut packet, 0x4000);
        assert!(translator.outgoing(packet).is_empty());

        let mut small = udp_packet(INTERNAL, REMOTE, 0x7778, b"fits", true);
        rewrite_frag(&mut small, 0x4000);
        let out = translator.outgoing(small);
        assert_eq!(out.len(), 1);
        assert_eq!(flags_frag(&out[0]), 0x4000);
        assert_valid_ipv4(&out[0]);

        let tiny = Translator::new(INTERNAL, EXTERNAL, 20);
        let packet = udp_packet(INTERNAL, REMOTE, 0x7779, &data[..100], true);
        assert!(
            tiny.outgoing(packet).is_empty(),
            "MTU too small should drop"
        );
    }

    #[test]
    fn icmp_quotes_respect_header_length_and_fragment_offset() {
        let translator = Translator::new(INTERNAL, EXTERNAL, MTU);
        let options = [0x94, 4, 0, 0];
        let data = b"quoted with options";
        let inner_payload = udp_segment(EXTERNAL, REMOTE, data, true);
        let inner = ip_packet(EXTERNAL, REMOTE, UDP, 1, 0, &options, &inner_payload);
        let quote_len = 24 + 8;
        let outer = icmp_error_packet(REMOTE, EXTERNAL, 2, 3, &inner[..quote_len]);
        let out = translator.incoming(outer).expect("icmp error with options");
        assert_valid_ipv4(&out);
        let h = header_len(&out);
        assert_eq!(checksum(&out[h..]), 0);
        let quote = &out[h + 8..];
        assert_eq!(ipv4_src(quote), INTERNAL);
        assert_eq!(checksum(&quote[..24]), 0);
        let expected = ip_packet(
            INTERNAL,
            REMOTE,
            UDP,
            1,
            0,
            &options,
            &udp_segment(INTERNAL, REMOTE, data, true),
        );
        assert_eq!(&quote[30..32], &expected[24 + 6..24 + 8]);

        let mut inner = udp_packet(EXTERNAL, REMOTE, 3, data, true);
        rewrite_frag(&mut inner, 0x0001);
        let outer = icmp_error_packet(REMOTE, EXTERNAL, 4, 3, &inner[..28]);
        let out = translator.incoming(outer).expect("later quoted fragment");
        assert_valid_ipv4(&out);
        let h = header_len(&out);
        assert_eq!(checksum(&out[h..]), 0);
        let quote = &out[h + 8..];
        assert_eq!(ipv4_src(quote), INTERNAL);
        assert_eq!(checksum(&quote[..20]), 0);
        assert_eq!(&quote[26..28], &inner[26..28]);

        let mut inner = udp_packet(EXTERNAL, REMOTE, 5, data, true);
        rewrite_frag(&mut inner, 0x2000);
        let outer = icmp_error_packet(REMOTE, EXTERNAL, 6, 3, &inner[..28]);
        let out = translator.incoming(outer).expect("first quoted fragment");
        let h = header_len(&out);
        let quote = &out[h + 8..];
        let expected = udp_packet(INTERNAL, REMOTE, 5, data, true);
        assert_eq!(&quote[26..28], &expected[26..28]);
    }

    #[test]
    fn a_first_fragment_still_lowers_mss_and_keeps_its_flag() {
        let translator = Translator::new(INTERNAL, EXTERNAL, 1280);
        let segment = tcp_segment(INTERNAL, REMOTE, 0x02, &[2, 4, 0x05, 0xb4], &[]);
        let packet = ip_packet(INTERNAL, REMOTE, TCP, 7, 0x2000, &[], &segment);
        let out = translator.outgoing(packet);
        assert_eq!(out.len(), 1);
        assert_eq!(flags_frag(&out[0]), 0x2000);
        assert_eq!(ipv4_src(&out[0]), EXTERNAL);
        let h = header_len(&out[0]);
        assert_eq!(&out[0][h + 20..h + 24], &[2, 4, 0x04, 0xd8]);
        assert_checksums_valid(&out[0]);
    }

    #[test]
    fn total_length_trims_trailing_bytes_and_rejects_a_longer_one() {
        let translator = Translator::new(INTERNAL, EXTERNAL, MTU);
        let mut packet = udp_packet(INTERNAL, REMOTE, 0x8888, b"payload", true);
        let original_len = packet.len();
        packet.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let out = translator.outgoing(packet);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].len(), original_len);
        assert_valid_ipv4(&out[0]);

        let mut packet = udp_packet(REMOTE, EXTERNAL, 0x8889, b"payload", true);
        let original_len = packet.len();
        packet.extend_from_slice(&[1, 2, 3]);
        let inc = translator.incoming(packet).expect("trimmed incoming");
        assert_eq!(inc.len(), original_len);
        assert_valid_ipv4(&inc);

        let mut packet = udp_packet(INTERNAL, REMOTE, 0x888a, b"payload", true);
        packet.truncate(packet.len() - 1);
        assert!(translator.outgoing(packet).is_empty());
    }

    #[test]
    fn foreign_and_broken_packets_are_dropped() {
        let translator = Translator::new(INTERNAL, EXTERNAL, MTU);
        let out_valid = tcp_packet(INTERNAL, REMOTE, 1, 0x10, &[], b"data");
        let in_valid = tcp_packet(REMOTE, EXTERNAL, 2, 0x10, &[], b"data");

        for len in 0..out_valid.len() {
            let cut = out_valid[..len].to_vec();
            assert!(
                translator.outgoing(cut.clone()).is_empty(),
                "outgoing accepted truncation {len}"
            );
            assert!(ipv4_source(&cut).is_none(), "source on truncation {len}");
        }
        for len in 0..in_valid.len() {
            let cut = in_valid[..len].to_vec();
            assert!(
                translator.incoming(cut.clone()).is_none(),
                "incoming accepted truncation {len}"
            );
        }

        let wrong_source = tcp_packet(REMOTE, EXTERNAL, 3, 0x10, &[], b"data");
        assert!(translator.outgoing(wrong_source.clone()).is_empty());
        assert_eq!(ipv4_source(&wrong_source), Some(REMOTE));
        let wrong_dest = tcp_packet(INTERNAL, REMOTE, 4, 0x10, &[], b"data");
        assert!(translator.incoming(wrong_dest).is_none());

        let mut ipv6 = vec![0u8; 40];
        ipv6[0] = 0x60;
        assert!(translator.outgoing(ipv6.clone()).is_empty());
        assert!(translator.incoming(ipv6.clone()).is_none());
        assert!(ipv4_source(&ipv6).is_none());

        let mut bad_ihl = out_valid.clone();
        bad_ihl[0] = 0x44;
        assert!(translator.outgoing(bad_ihl).is_empty());

        let mut bad_total = out_valid.clone();
        bad_total[2..4].copy_from_slice(&20u16.to_be_bytes());
        assert!(translator.outgoing(bad_total).is_empty());

        let mut bad_options = ip_packet(
            INTERNAL,
            REMOTE,
            UDP,
            5,
            0,
            &[2, 0, 0, 0],
            &udp_segment(INTERNAL, REMOTE, b"x", true),
        );
        assert!(translator
            .outgoing(std::mem::take(&mut bad_options))
            .is_empty());

        let options = [0x94, 4, 0, 0];
        let payload = udp_segment(INTERNAL, REMOTE, b"opts", true);
        let with_options = ip_packet(INTERNAL, REMOTE, UDP, 6, 0, &options, &payload);
        assert_eq!(ipv4_source(&with_options), Some(INTERNAL));
        let out = translator.outgoing(with_options);
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0][20..24], &options);
        assert_valid_ipv4(&out[0]);

        let payload = udp_segment(REMOTE, EXTERNAL, b"opts", true);
        let with_options = ip_packet(REMOTE, EXTERNAL, UDP, 7, 0, &options, &payload);
        let inc = translator.incoming(with_options).expect("options incoming");
        assert_eq!(ipv4_dst(&inc), INTERNAL);
        assert_eq!(&inc[20..24], &options);
        assert_checksums_valid(&inc);
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0
        }
    }

    #[test]
    fn random_and_mutated_packets_never_panic_and_stay_valid() {
        let translator = Translator::new(INTERNAL, EXTERNAL, 1280);
        let bases = vec![
            tcp_packet(INTERNAL, REMOTE, 1, 0x02, &[2, 4, 0x05, 0xb4], b"hello"),
            udp_packet(INTERNAL, REMOTE, 2, &[0x55; 1400], true),
            tcp_packet(REMOTE, EXTERNAL, 3, 0x12, &[2, 4, 0x05, 0xb4], b""),
            udp_packet(REMOTE, EXTERNAL, 4, &[0xaa; 100], true),
            icmp_echo_packet(INTERNAL, REMOTE, 5, 8, b"ping"),
            icmp_echo_packet(REMOTE, EXTERNAL, 6, 0, b"ping"),
            {
                let inner = udp_packet(EXTERNAL, REMOTE, 7, b"inside", false);
                icmp_error_packet(REMOTE, EXTERNAL, 8, 3, &inner[..28])
            },
            {
                let inner = udp_packet(REMOTE, INTERNAL, 9, b"inside", false);
                icmp_error_packet(INTERNAL, REMOTE, 10, 11, &inner[..28])
            },
            ip_packet(
                INTERNAL,
                REMOTE,
                UDP,
                11,
                0,
                &[0x94, 4, 0, 0, 0x95, 4, 0, 0],
                &udp_segment(INTERNAL, REMOTE, b"opts", true),
            ),
        ];

        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let check = |packet: &[u8]| {
            let outs = translator.outgoing(packet.to_vec());
            for out in &outs {
                assert_valid_ipv4(out);
                assert_eq!(ipv4_src(out), EXTERNAL);
            }
            if let Some(incoming) = translator.incoming(packet.to_vec()) {
                assert_valid_ipv4(&incoming);
                assert_eq!(ipv4_dst(&incoming), INTERNAL);
            }
            if let Some(source) = ipv4_source(packet) {
                assert_eq!(
                    source,
                    Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15])
                );
            }
        };

        for _ in 0..1000 {
            let len = (rng.next() % 200) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            check(&bytes);
        }
        for _ in 0..1000 {
            let base = &bases[(rng.next() as usize) % bases.len()];
            let mut mutated = base.clone();
            if rng.next().is_multiple_of(4) && !mutated.is_empty() {
                let len = (rng.next() as usize) % mutated.len();
                mutated.truncate(len);
            }
            let flips = 1 + (rng.next() % 5) as usize;
            for _ in 0..flips {
                if mutated.is_empty() {
                    break;
                }
                let idx = (rng.next() as usize) % mutated.len();
                mutated[idx] = rng.next() as u8;
            }
            check(&mutated);
        }
    }
}
