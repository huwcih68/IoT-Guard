"""Build deterministic, local-only IP traffic observations. No sockets are opened."""
from pathlib import Path
from struct import pack
from ipaddress import IPv4Address
import json

BASE = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
BASE.mkdir(exist_ok=True, parents=True)
T = 1767225600


def dns_packet(i, reply):
    # Reserved TEST-NET resolver and .test names. MACs are locally administered.
    src = IPv4Address("192.168.10." + str(21 + i % 3)).packed
    dst = IPv4Address("192.0.2.53").packed
    mac = bytes.fromhex("0200000000") + bytes([21 + i % 3])
    gateway = bytes.fromhex("020102030405")
    port = 40000 + i
    code = 0x8183 if reply and i % 3 == 0 else 0x8180 if reply else 0x0100
    answer = code == 0x8180
    name = ["motion", "time", "light"][i % 3].encode("ascii")
    payload = pack("!6H", 1000+i, code, 1, int(answer), 0, 0)
    payload += bytes([len(name)]) + name + b"\x04test\0" + pack("!HH", 1, 1)
    if answer:
        payload += pack("!HHHIH", 0xc00c, 1, 1, 120, 4) + IPv4Address("203.0.113.4").packed
    if reply:
        src, dst, mac, gateway = dst, src, gateway, mac
    udp = pack("!4H", 53 if reply else port, port if reply else 53, len(payload)+8, 0)
    hdr = pack("!BBHHHBBH4s4s", 0x45, 0, 28+len(payload), i, 0, 64, 17, 0, src, dst)
    total = sum(int.from_bytes(hdr[x:x+2], "big") for x in range(0, 20, 2))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    ip = hdr[:10] + pack("!H", 65535-total) + hdr[12:]
    return gateway + mac + b"\x08\x00" + ip + udp + payload


def main():
    with (BASE / "resolver-lab.pcap").open("wb") as f:
        f.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i in range(240):
            for reply in (False, True):
                pkt = dns_packet(i, reply)
                f.write(pack("<IIII", T+i, 12000*reply, len(pkt), len(pkt)) + pkt)
    common = {"ts": T, "id.orig_h": "192.168.10.21", "id.resp_h": "192.0.2.53",
              "id.orig_p": 52514, "id.resp_p": 53, "proto": "udp"}
    for kind, extra in {
        "conn": dict(orig_bytes=83, resp_bytes=120, duration=0.12, orig_pkts=1, resp_pkts=1, conn_state="SF"),
        "dns": dict(query="time.test", qtype_name="A", rcode_name="NOERROR", answers=["203.0.113.4"]),
        "http": dict(host="lab.test", method="GET"),
        "ssl": dict(server_name="lab.test", version="TLSv13"),
        "dhcp": dict(assigned_addr="192.168.10.21", server_addr="192.168.10.1", mac="02:00:00:00:00:15", host_name="lab-unit"),
        "files": dict(fuid="sample", sha256="a"*64),
        "notice": dict(note="Sample::Notice"),
        "weird": dict(name="sample_event"),
    }.items():
        row = (common if kind != "dhcp" else {"ts":T}) | extra
        (BASE / (kind+".log")).write_text(json.dumps(row)+"\n", encoding="utf8")
    (BASE / "observations.csv").write_text(
        "ts,src,dst,sport,dport,proto,bytes,mac,dst_mac,domain,qtype,rcode\n"
        "1767225600000,192.168.10.21,192.0.2.53,53001,53,udp,83,02:00:00:00:00:15,,time.test,A,\n", encoding="utf8")


if __name__ == "__main__":
    main()
