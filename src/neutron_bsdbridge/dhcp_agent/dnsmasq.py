"""Dnsmasq config rendering."""

import dataclasses
import ipaddress
import os

from neutron_bsdbridge import constants, names

LEASE_TIME = "86400s"


@dataclasses.dataclass(frozen=True)
class Subnet:
    """One subnet dnsmasq serves."""

    id: str
    cidr: str
    gateway_ip: str | None = None
    dns: tuple = ()


@dataclasses.dataclass(frozen=True)
class HostEntry:
    """One port's reservation in one subnet."""

    mac: str
    ip: str


@dataclasses.dataclass(frozen=True)
class DhcpNetwork:
    """One network's desired dhcp service."""

    network_id: str
    port_id: str
    mac: str
    ips: tuple
    subnets: tuple
    hosts: tuple
    mtu: int | None = None

    @property
    def jail(self):
        """Return the network's jail name."""
        return names.dhcp_jail_name(self.network_id)

    @property
    def dhcp_if(self):
        """Return the host-side epair name."""
        return names.dhcp_if_name(self.port_id)


def state_dir(base, network_id):
    """Return the per-network state directory path."""
    return os.path.join(base, "dhcp", network_id)


def hosts_text(net):
    """Render the dhcp-hostsfile, one reservation per line."""
    lines = []
    for entry in net.hosts:
        name = "host-" + entry.ip.replace(".", "-").replace(":", "-")
        address = f"[{entry.ip}]" if ":" in entry.ip else entry.ip
        lines.append(f"{entry.mac},{name},{address}")
    return "".join(line + "\n" for line in sorted(lines))


def opts_text(net):
    """Render the dhcp-optsfile with per-subnet options."""
    # an option with no value makes dnsmasq send nothing instead of itself
    lines = []
    for subnet in net.subnets:
        if ":" in subnet.cidr:
            if subnet.dns:
                servers = ",".join(f"[{server}]" for server in subnet.dns)
                lines.append(f"tag:{subnet.id},option6:dns-server,{servers}")
            continue
        if subnet.gateway_ip:
            lines.append(f"tag:{subnet.id},option:router,{subnet.gateway_ip}")
        else:
            lines.append(f"tag:{subnet.id},option:router")
        if subnet.dns:
            lines.append(f"tag:{subnet.id},option:dns-server,{','.join(subnet.dns)}")
        else:
            lines.append(f"tag:{subnet.id},option:dns-server")
        if net.mtu:
            lines.append(f"tag:{subnet.id},option:mtu,{net.mtu}")
    return "".join(line + "\n" for line in lines)


def argv(net, base, dnsmasq_path=constants.DNSMASQ):
    """Return the dnsmasq argv for one network."""
    directory = state_dir(base, net.network_id)
    parts = [
        dnsmasq_path,
        "--conf-file=/dev/null",
        "--no-hosts",
        "--no-resolv",
        "--port=0",
        "--interface=" + constants.DHCP_JAIL_IF,
        "--bind-interfaces",
        f"--pid-file={directory}/pid",
        f"--dhcp-hostsfile={directory}/hosts",
        f"--dhcp-optsfile={directory}/opts",
        f"--dhcp-leasefile={directory}/leases",
        "--dhcp-authoritative",
    ]
    for subnet in net.subnets:
        network = ipaddress.ip_network(subnet.cidr)
        size = network.prefixlen if network.version == 6 else network.netmask
        parts.append(
            f"--dhcp-range=set:{subnet.id},{network.network_address},"
            f"static,{size},{LEASE_TIME}"
        )
    return tuple(parts)


def live_leases(text, net):
    """Return the leasefile text without leases another reservation displaced."""
    reserved = {entry.ip: entry.mac for entry in net.hosts}
    lines = []
    for line in text.splitlines(keepends=True):
        fields = line.split()
        # only an IPv4 lease carries the mac in its second field
        if len(fields) > 2 and fields[1].count(":") == 5:
            if reserved.get(fields[2], fields[1]) != fields[1]:
                continue
        lines.append(line)
    return "".join(lines)
