from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, CONFIG_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, arp, tcp, udp
from ryu.lib import hub

from ryu.app.wsgi import WSGIApplication, ControllerBase, route
from webob import Response
import json
import time
from collections import defaultdict

_GUARDIAN_INSTANCE_NAME = 'guardian_api_app' #internal name of controller for wsagi to to refer

class SdnGuardian(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION] #openflow 1.3 version most stable 
    _CONTEXTS = { 'wsgi': WSGIApplication } 

    #params
    WINDOW_SEC = 5 # monitoring window
    BLOCK_SECS = 120 # unblock time
    MAX_PPS = 800 # flood threshold
    MAX_BPS = 8_000_000 # 8 Mbps
    MAX_SYN_RATE = 400 # syn
    MAX_UNIQUE_DPORTS = 120 # sliding window unique TCP dports
    COOLDOWN_SEC = 10 # alert spam guard
    LIMIT_TO_TCP_ONLY = False # True for dropping only TCP, False for dropping all IP
    COOKIE_BLOCK = 0xDEADB10C # cookie tag for block flows so it will be easier to remove them 

    def __init__(self, *args, **kwargs):
        super(SdnGuardian, self).__init__(*args, **kwargs)
        self.mac_to_port = defaultdict(dict)
        #storing switch conn to controller
        self.datapaths = {}
        #dict for stats of hosts
        self.stats = defaultdict(lambda: {
            'pkts': 0, 'bytes': 0,
            'prev_pkts': 0, 'prev_bytes': 0,
            'syns': 0, 'prev_syns': 0,
            'pps': 0.0, 'bps': 0.0, 'syn_rate': 0.0,
            'uniq_ports': 0,
            'last_seen': 0.0,
            'unique_ports': {},  
            'blocked': False,
            'last_alert': 0.0,
            'blocked_until': 0.0
        })

        # background loop for monitoring
        self._monitor_thread = hub.spawn(self._monitor_loop)

        # registering http dashboard
        wsgi = kwargs.get('wsgi')
        if wsgi is not None:
            wsgi.register(GuardianRest, {_GUARDIAN_INSTANCE_NAME: self})

    # Switch management 
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    #installing default rules when switches are connected
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser

        # sending unknown packet to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self._add_flow(dp, priority=0, match=match, actions=actions)

        #send all IPv4 TCP traffic to controller. Used for flooding detection
        match = parser.OFPMatch(eth_type=0x0800, ip_proto=6)
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self._add_flow(dp, priority=15, match=match, actions=actions)

        self.datapaths[dp.id] = dp
        self.logger.info("Switch connected: dpid=%s", dp.id)

    #call function when switch changes state
    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change_handler(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)

    def _add_flow(self, dp, priority, match, actions=None, buffer_id=None, idle_timeout=0, hard_timeout=0, cookie=0):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        inst = []
        if actions is not None:
            inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        kwargs = dict(datapath=dp, priority=priority, match=match,
                      instructions=inst, idle_timeout=idle_timeout,
                      hard_timeout=hard_timeout, cookie=cookie)
        if buffer_id:
            kwargs['buffer_id'] = buffer_id
        mod = parser.OFPFlowMod(**kwargs)
        dp.send_msg(mod)

    def _packet_out(self, dp, data, in_port, out_port):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        actions = [parser.OFPActionOutput(out_port)]
        out = parser.OFPPacketOut(datapath=dp, buffer_id=ofp.OFP_NO_BUFFER,
                                  in_port=in_port, actions=actions, data=data)
        dp.send_msg(out)

    #function to handle packet that arrive to controller in normal state 
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        msg = ev.msg
        dp, ofp, parser = msg.datapath, msg.datapath.ofproto, msg.datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if not eth:
            return
        if eth.ethertype == 0x88cc:  # LLDP
            return

        dst = eth.dst
        src = eth.src

        # rememeber source that live on this port
        self.mac_to_port[dp.id][src] = in_port

        # extract IPv4 header
        ip4 = pkt.get_protocol(ipv4.ipv4)
        if ip4:
            now = time.time()
            s_ip = ip4.src
            st = self.stats[s_ip]
            st['pkts'] += 1
            st['bytes'] += len(msg.data)
            st['last_seen'] = now

            tcpp = pkt.get_protocol(tcp.tcp)
            if tcpp:
                dport = int(tcpp.dst_port)
                st['unique_ports'][dport] = now
                syn = (tcpp.bits & 0x02) != 0
                ack = (tcpp.bits & 0x10) != 0
                if syn and not ack:
                    st['syns'] += 1

        # forward if mac is known otherwise flood
        if dst in self.mac_to_port[dp.id]:
            out_port = self.mac_to_port[dp.id][dst]
        else:
            out_port = ofp.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofp.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_src=src, eth_dst=dst)
            self._add_flow(dp, priority=10, match=match, actions=actions, idle_timeout=20)

        self._packet_out(dp, msg.data, in_port, out_port)

    #monitoring and detection
    def _monitor_loop(self):
        while True:
            try:
                self._age_unique_ports()
                self._scan_for_attacks()
            except Exception as e:
                self.logger.exception("Monitor loop error: %s", e)
            hub.sleep(self.WINDOW_SEC)

    def _age_unique_ports(self):
        now = time.time()
        cutoff = now - self.WINDOW_SEC
        for st in self.stats.values():
            for d in list(st['unique_ports'].keys()):
                if st['unique_ports'][d] < cutoff:
                    st['unique_ports'].pop(d, None)

    def _scan_for_attacks(self):
        now = time.time()
        for s_ip, st in list(self.stats.items()):
            if now - st['last_seen'] > 10 * self.WINDOW_SEC:
                continue

            # compute new packets,bytes and syns since last scan
            d_pkts  = st['pkts']  - st['prev_pkts']
            d_bytes = st['bytes'] - st['prev_bytes']
            d_syns  = st['syns']  - st['prev_syns']

            pps = d_pkts / max(1, self.WINDOW_SEC)
            bps = d_bytes / max(1, self.WINDOW_SEC)
            syn_rate = d_syns / max(1, self.WINDOW_SEC)
            uniq_ports = len(st['unique_ports'])

            # update stats dict
            st['pps'], st['bps'], st['syn_rate'], st['uniq_ports'] = pps, bps, syn_rate, uniq_ports
            st['prev_pkts'], st['prev_bytes'], st['prev_syns'] = st['pkts'], st['bytes'], st['syns']

            if st['blocked']:
                continue

            #check for attack
            flooding = (pps >= self.MAX_PPS) or (bps >= self.MAX_BPS) or (syn_rate >= self.MAX_SYN_RATE)
            portscan = (uniq_ports >= self.MAX_UNIQUE_DPORTS)

            if flooding or portscan:
                if now - st['last_alert'] < self.COOLDOWN_SEC:
                    continue
                st['last_alert'] = now

                reason_bits = []
                if flooding:
                    reason_bits.append(f"FLOOD pps={pps:.0f} bps={bps:.0f} syn/s={syn_rate:.0f}")
                if portscan:
                    reason_bits.append(f"PORTSCAN unique_dports={uniq_ports}")
                self.logger.warning("ALERT: %s from %s -> blocking %ds", "; ".join(reason_bits), s_ip, self.BLOCK_SECS)
                self._block_source_ip(s_ip)
                st['blocked'] = True

            if st['blocked'] and time.time() >= st.get('blocked_until', 0):
                st['blocked'] = False
                st['blocked_until'] = 0.0

    def _block_source_ip(self, src_ip):
        for dp in list(self.datapaths.values()):
            parser, ofp = dp.ofproto_parser, dp.ofproto
            if self.LIMIT_TO_TCP_ONLY:
                match = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip, ip_proto=6)
            else:
                match = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip)
            #flow rule to take no actions toward blocked host
            mod = parser.OFPFlowMod(
                datapath=dp,
                priority=2000,
                match=match,
                instructions=[],
                idle_timeout=0,
                hard_timeout=self.BLOCK_SECS,
                cookie=self.COOKIE_BLOCK
            )
            dp.send_msg(mod)
        st = self.stats[src_ip]
        st['blocked'] = True
        st['blocked_until'] = time.time() + self.BLOCK_SECS
        self.logger.info("Blocked %s on all switches (cookie=0x%x)", src_ip, self.COOKIE_BLOCK)

    def _unblock_source_ip(self, src_ip):
        #delete flock flow rule and mark as unblocked
        for dp in list(self.datapaths.values()):
            parser, ofp = dp.ofproto_parser, dp.ofproto
            if self.LIMIT_TO_TCP_ONLY:
                match = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip, ip_proto=6)
            else:
                match = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip)
            mod = parser.OFPFlowMod(
                datapath=dp,
                command=ofp.OFPFC_DELETE,
                out_port=ofp.OFPP_ANY,
                out_group=ofp.OFPG_ANY,
                match=match,
                cookie=self.COOKIE_BLOCK,
                cookie_mask=0xffffffffffffffff
            )
            dp.send_msg(mod)
        st = self.stats.get(src_ip)
        if st:
            st['blocked'] = False
            st['blocked_until'] = 0.0
        self.logger.info("Unblocked %s (deleted block flows by cookie)", src_ip)

    # data for dahsboard
    def list_hosts_view(self):
        #return json format for every host
        now = time.time()
        rows = []
        for ip, st in self.stats.items():
            if st['last_seen'] == 0:
                continue
            rows.append({
                "ip": ip,
                "blocked": bool(st['blocked'] and time.time() < st.get('blocked_until', 0)),
                "blocked_until_s": max(0, int(st.get('blocked_until', 0) - time.time())),
                "pps": round(st['pps'], 2),
                "bps": int(st['bps']),
                "syn_rate": round(st['syn_rate'], 2),
                "unique_dports": int(st['uniq_ports']),
                "last_seen_s_ago": round(max(0, now - st['last_seen']), 1),
                "total_pkts": int(st['pkts']),
                "total_bytes": int(st['bytes'])
            })
        # stable ordering: newest first
        rows.sort(key=lambda r: r["last_seen_s_ago"])
        return rows

    def host_view(self, ip):
        for row in self.list_hosts_view():
            if row['ip'] == ip:
                return row
        return None


# REST 
#json helper function
def _json_resp(data, status=200):
        return Response(
            status=status,
            content_type='application/json; charset=utf-8',
            body=json.dumps(data).encode('utf-8')
        )
#html helper function
def _html_resp(html, status=200):
    return Response(
        status=status,
        content_type='text/html; charset=utf-8',
        body=html.encode('utf-8')
    )
class GuardianRest(ControllerBase):
    def __init__(self, req, link, data, **config):
        super(GuardianRest, self).__init__(req, link, data, **config)
        self.guardian = data[_GUARDIAN_INSTANCE_NAME]


    @route('guardian', '/guardian', methods=['GET'])
    def index(self, req, **kwargs):
        # Simple HTML dashboard (auto-refresh)
        html = """<!doctype html>
<html>
<head>
  <title>SDN Guardian</title>
  <meta http-equiv="refresh" content="3">
  <style>
    body{font-family:system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:24px;background:#0b0e12;color:#e6edf3}
    h1{font-weight:700;font-size:22px;margin:0 0 12px}
    .muted{color:#9da7b3}
    table{border-collapse:collapse;width:100%;margin-top:8px}
    th,td{padding:8px 10px;border-bottom:1px solid #1e232b;text-align:left}
    th{position:sticky;top:0;background:#10151b}
    .pill{padding:2px 8px;border-radius:9999px;display:inline-block;font-size:12px}
    .ok{background:#10331f;color:#4ad66d}
    .bad{background:#3a1214;color:#ff6b6b}
    button{background:#243447;color:#e6edf3;border:1px solid #44515f;border-radius:8px;padding:6px 10px;cursor:pointer}
    button:hover{background:#2c3d4e}
    code{background:#141a21;padding:2px 6px;border-radius:6px}
  </style>
</head>
<body>
  <h1>SDN Guardian <span class="muted">(auto-refresh 3s)</span></h1>
  <div class="muted">Endpoints: <code>/guardian/hosts</code>, <code>/guardian/hosts/&lt;ip&gt;</code>, <code>POST /guardian/unblock/&lt;ip&gt;</code></div>
  <div id="table"></div>
  <script>
    async function load(){
      const r = await fetch('/guardian/hosts');
      const rows = await r.json();
      let html = '<table><thead><tr><th>IP</th><th>Status</th><th>PPS</th><th>BPS</th><th>SYN/s</th><th>Unique dports</th><th>Last seen (s)</th><th>Total pkts</th><th>Total bytes</th><th>Actions</th></tr></thead><tbody>';
      for (const x of rows){
        const status = x.blocked ? '<span class="pill bad">BLOCKED</span>' : '<span class="pill ok">OK</span>';
        html += `<tr>
          <td>${x.ip}</td>
          <td>${status}</td>
          <td>${x.pps}</td>
          <td>${x.bps}</td>
          <td>${x.syn_rate}</td>
          <td>${x.unique_dports}</td>
          <td>${x.last_seen_s_ago}</td>
          <td>${x.total_pkts}</td>
          <td>${x.total_bytes}</td>
          <td>${x.blocked ? '<button onclick="unblock(\\''+x.ip+'\\')">Unblock</button>' : ''}</td>
        </tr>`;
      }
      html += '</tbody></table>';
      document.getElementById('table').innerHTML = html;
    }
    async function unblock(ip){
      await fetch('/guardian/unblock/' + ip, {method:'POST'});
      setTimeout(load, 300);
    }
    load();
  </script>
</body>
</html>"""
        return _html_resp(html)

    @route('guardian', '/guardian/hosts', methods=['GET'])
    def list_hosts(self, req, **kwargs):
        rows = self.guardian.list_hosts_view()
        return _json_resp(rows)

    @route('guardian', '/guardian/hosts/{ip}', methods=['GET'])
    def get_host(self, req, **kwargs):
        ip = kwargs.get('ip')
        row = self.guardian.host_view(ip)
        if row is None:
            return _json_resp({"error": f"host {ip} not found"}, status=404)
        return _json_resp(row)

    @route('guardian', '/guardian/unblock/{ip}', methods=['POST'])
    def unblock(self, req, **kwargs):
        ip = kwargs.get('ip')
        self.guardian._unblock_source_ip(ip)
        return _json_resp({"ok": True, "ip": ip})
    
   
