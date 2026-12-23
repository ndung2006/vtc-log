#!/usr/bin/env python3
"""Poll bang thong cong switch Cisco qua SNMP IF-MIB 64-bit counters.
Moi phut: ifName/ifOperStatus/ifHCInOctets/ifHCOutOctets, tinh Mbps
tu chenh counter, in dong NET_POLL va gui syslog-ng UDP 514.
Bo mau khi counter giam hoac khoang cach qua xa chu ky."""
import json, os, socket, subprocess, sys, time
HOSTS=os.environ.get("NET_POLL_HOSTS","192.168.20.99,192.168.90.1").split(",")
COMMUNITY=os.environ.get("SNMP_COMMUNITY","")
STATE=os.environ.get("NET_POLL_STATE","/manifest/net-poll-state.json")
SYSLOG=os.environ.get("NET_POLL_SYSLOG","syslog-ng:514")
def walk(host,oid):
    out=subprocess.run(["snmpwalk","-v2c","-c",COMMUNITY,"-t","3","-r","1","-Oqn",host,oid],capture_output=True,text=True,timeout=30)
    d={}
    for line in out.stdout.splitlines():
        parts=line.split(None,1)
        if len(parts)<2: continue
        idx=parts[0].rsplit(".",1)[-1]
        d[idx]=parts[1].strip().strip('"')
    return d
def poll_host(HOST):
    if not COMMUNITY:
        print("NET_POLL loi: thieu SNMP_COMMUNITY",file=sys.stderr); return 2
    names=walk(HOST,"1.3.6.1.2.1.31.1.1.1.1"); oper=walk(HOST,"1.3.6.1.2.1.2.2.1.8")
    cin=walk(HOST,"1.3.6.1.2.1.31.1.1.1.6"); cout=walk(HOST,"1.3.6.1.2.1.31.1.1.1.10")
    if not names:
        print(f"NET_POLL host={HOST} status=timeout"); return 0
    try: prev=json.load(open(STATE+"-"+HOST))
    except Exception: prev={}
    now=time.time(); cur={"t":now,"in":cin,"out":cout}
    lines=[]
    for idx,name in sorted(names.items(),key=lambda x:int(x[0])):
        if oper.get(idx) not in ("1","up") or name.startswith(("VLAN","Nu","ha","ssl")): continue
        line=f"NET_POLL host={HOST} if={name} idx={idx}"
        dt=now-prev.get("t",0)
        if 20<=dt<=300 and idx in prev.get("in",{}) and idx in prev.get("out",{}):
            din=int(cin.get(idx,0))-int(prev["in"][idx]); dout=int(cout.get(idx,0))-int(prev["out"][idx])
            if din>=0 and dout>=0:
                line+=f" in_mbps={din*8/dt/1e6:.3f} out_mbps={dout*8/dt/1e6:.3f} interval_s={dt:.0f}"
        lines.append(line); print(line)
    try: json.dump(cur,open(STATE+"-"+HOST,"w"))
    except Exception: pass
    try:
        host,port=SYSLOG.rsplit(":",1); s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        for line in lines: s.sendto(line.encode(),(host,int(port)))
    except Exception: pass
    return 0
def main():
    rc=0
    for h in HOSTS:
        rc=poll_host(h) or rc
    return rc

if __name__=="__main__": sys.exit(main())
