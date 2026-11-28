"""The system (dnspython) backend against a tiny local DNS server."""

import asyncio

import dns.flags
import dns.message
import dns.rcode
import dns.rrset

from mailchecker.dns import DNS, SystemBackend, reverse_ip

RECORDS = {
    ("example.test.", "TXT"): ['"v=spf1 " "include:x.test -all"'],
    ("example.test.", "MX"): ["10 mx.example.test."],
    ("mx.example.test.", "A"): ["192.0.2.25"],
    ("alias.example.test.", "CNAME"): ["mx.example.test."],
}


class Server(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        q = dns.message.from_wire(data)
        r = dns.message.make_response(q)
        r.flags |= dns.flags.AA
        qname = q.question[0].name.to_text()
        qtype = dns.rdatatype.to_text(q.question[0].rdtype)
        name = qname
        if (name, "CNAME") in RECORDS and qtype != "CNAME":
            target = RECORDS[(name, "CNAME")][0]
            r.answer.append(dns.rrset.from_text(name, 300, "IN", "CNAME", target))
            name = target
        if (name, qtype) in RECORDS:
            r.answer.append(dns.rrset.from_text(name, 300, "IN", qtype, *RECORDS[(name, qtype)]))
        elif not any(k[0] == name for k in RECORDS):
            r.set_rcode(dns.rcode.NXDOMAIN)
        self.transport.sendto(r.to_wire(), addr)


def test_system_backend_rcodes_txt_join_and_cname():
    async def go():
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(Server, local_addr=("127.0.0.1", 0))
        port = transport.get_extra_info("sockname")[1]
        backend = SystemBackend(["127.0.0.1"], timeout=3)
        backend.resolver.port = port
        d = DNS(backend)
        try:
            txt = await d.txt("example.test")
            mx = await d.query("example.test", "MX")
            nodata = await d.query("example.test", "AAAA")
            nx = await d.query("missing.example.test", "A")
            alias = await d.query("alias.example.test", "A")
        finally:
            transport.close()
        return txt, mx, nodata, nx, alias

    txt, mx, nodata, nx, alias = asyncio.run(go())
    assert txt.records == ["v=spf1 include:x.test -all"]  # strings joined without separators
    assert mx.records == ["10 mx.example.test"]
    assert nodata.nodata and nodata.rcode == "NOERROR"
    assert nx.nxdomain
    assert alias.records == ["192.0.2.25"] and alias.cname == "mx.example.test"


def test_reverse_ip():
    assert reverse_ip("192.0.2.1") == "1.2.0.192"
    assert reverse_ip("2001:db8::1").endswith("8.b.d.0.1.0.0.2")
