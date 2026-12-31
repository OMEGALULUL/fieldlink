// MikroTik menus offered in the app. Any other menu can still be opened by typing its path.
const MENUS = [
  ["Wireless", [
    { p: "/interface/wireless", l: "Wireless interfaces", show: ["ssid", "frequency", "channel-width", "mode"], first: ["ssid", "frequency", "band", "channel-width", "mode", "security-profile", "tx-power", "tx-power-mode", "country"] },
    { p: "/interface/wireless/security-profiles", l: "Security profiles", show: ["mode", "authentication-types"], add: ["name", "mode", "authentication-types", "wpa2-pre-shared-key"] },
    { p: "/interface/wireless/access-list", l: "Access list", show: ["mac-address", "interface"], add: ["mac-address", "interface", "authentication", "comment"] },
    { p: "/interface/wifi", l: "WiFi interfaces (newer models)", show: ["configuration.ssid", "channel.frequency"], first: ["configuration.ssid", "channel.frequency", "channel.width", "configuration.mode", "security.passphrase"] },
    { p: "/interface/w60g", l: "60 GHz interfaces", show: ["ssid", "frequency", "mode"], first: ["ssid", "frequency", "mode", "password"] },
  ]],
  ["Addresses and routing", [
    { p: "/ip/address", l: "IP addresses", show: ["interface", "comment"], add: ["address", "interface", "comment"] },
    { p: "/ip/route", l: "Routes", show: ["gateway", "distance"], add: ["dst-address", "gateway", "distance", "comment"] },
    { p: "/ip/dns", l: "DNS", single: 1, first: ["servers", "allow-remote-requests"] },
    { p: "/ip/arp", l: "ARP", show: ["mac-address", "interface"], add: ["address", "mac-address", "interface"] },
    { p: "/ip/neighbor", l: "Neighbours", show: ["address", "interface", "board"], look: 1 },
    { p: "/ip/pool", l: "Address pools", show: ["ranges"], add: ["name", "ranges"] },
  ]],
  ["Interfaces", [
    { p: "/interface", l: "All interfaces", show: ["type", "comment"], first: ["name", "mtu", "comment"] },
    { p: "/interface/ethernet", l: "Ethernet ports", show: ["speed", "mac-address"], first: ["name", "auto-negotiation", "speed", "comment"] },
    { p: "/interface/bridge", l: "Bridges", show: ["protocol-mode"], add: ["name", "protocol-mode", "comment"] },
    { p: "/interface/bridge/port", l: "Bridge ports", show: ["bridge", "pvid"], add: ["interface", "bridge", "pvid"] },
    { p: "/interface/vlan", l: "VLANs", show: ["vlan-id", "interface"], add: ["name", "vlan-id", "interface", "comment"] },
  ]],
  ["Clients", [
    { p: "/interface/pppoe-client", l: "PPPoE client", show: ["user", "interface"], add: ["name", "interface", "user", "password", "add-default-route", "use-peer-dns"] },
    { p: "/ppp/secret", l: "PPP users", show: ["service", "profile", "comment"], add: ["name", "password", "service", "profile", "comment"] },
    { p: "/ppp/active", l: "PPP connected now", show: ["address", "uptime"], look: 1 },
    { p: "/ip/dhcp-client", l: "DHCP client", show: ["status", "address"], add: ["interface", "add-default-route", "use-peer-dns"] },
    { p: "/ip/dhcp-server", l: "DHCP server", show: ["interface", "address-pool"], add: ["name", "interface", "address-pool", "lease-time"] },
    { p: "/ip/dhcp-server/network", l: "DHCP networks", show: ["gateway", "dns-server"], add: ["address", "gateway", "dns-server"] },
    { p: "/ip/dhcp-server/lease", l: "DHCP leases", show: ["mac-address", "host-name", "status"], add: ["address", "mac-address", "server", "comment"] },
    { p: "/queue/simple", l: "Speed limits (queues)", show: ["target", "max-limit"], add: ["name", "target", "max-limit", "comment"] },
  ]],
  ["Firewall", [
    { p: "/ip/firewall/filter", l: "Filter rules", rules: 1, add: ["chain", "action", "protocol", "dst-port", "src-address", "dst-address", "in-interface", "comment"] },
    { p: "/ip/firewall/nat", l: "NAT and port forwards", rules: 1, add: ["chain", "action", "protocol", "dst-port", "to-addresses", "to-ports", "in-interface", "out-interface", "comment"] },
    { p: "/ip/firewall/mangle", l: "Mangle", rules: 1, add: ["chain", "action", "src-address", "new-packet-mark", "comment"] },
    { p: "/ip/firewall/address-list", l: "Address lists", show: ["list", "timeout"], add: ["list", "address", "comment"] },
  ]],
  ["Router", [
    { p: "/system/identity", l: "Router name", single: 1 },
    { p: "/ip/service", l: "Management services", show: ["port", "address"], first: ["port", "address"] },
    { p: "/user", l: "Router users", show: ["group", "last-logged-in"], add: ["name", "password", "group"] },
    { p: "/snmp", l: "SNMP", single: 1 },
    { p: "/system/ntp/client", l: "Time (NTP)", single: 1 },
    { p: "/system/scheduler", l: "Scheduled scripts", show: ["interval", "next-run"], add: ["name", "interval", "on-event"] },
    { p: "/log", l: "Router log", look: 1, log: 1 },
  ]],
];
const CHOICES = {
  protocol: ["tcp", "udp", "icmp", "gre", "ipsec-esp"], service: ["pppoe", "any", "l2tp", "pptp"], group: ["full", "write", "read"],
  "channel-width": ["20mhz", "10mhz", "5mhz", "20/40mhz-Ce", "20/40mhz-eC", "20/40mhz-XX", "20/40/80mhz-Ceee", "20/40/80mhz-XXXX"],
  mode: ["ap-bridge", "bridge", "station", "station-bridge", "station-wds", "station-pseudobridge"],
  "protocol-mode": ["none", "rstp", "stp", "mstp"], "wireless-protocol": ["any", "802.11", "nstreme", "nv2", "nv2-nstreme-802.11"],
  "tx-power-mode": ["default", "all-rates-fixed", "card-rates", "manual-table"],
};
