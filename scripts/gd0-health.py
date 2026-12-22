#!/usr/bin/env python3
"""Kiem tra suc khoe GD0: ISM gan index, dung luong index, dia /raw."""
import base64, json, os, shutil, ssl, urllib.request
URL=os.environ.get("INDEXER_URL","https://wazuh.indexer:9200").rstrip("/")
USER=os.environ.get("INDEXER_USERNAME","admin"); PASS=os.environ.get("INDEXER_PASSWORD","")
CTX=ssl._create_unverified_context()
def get(path):
    req=urllib.request.Request(URL+path,headers={"Authorization":"Basic "+base64.b64encode(f"{USER}:{PASS}".encode()).decode()})
    with urllib.request.urlopen(req,timeout=30,context=CTX) as r: return json.load(r)
for pat in ["wazuh-archives-4.x-*","wazuh-alerts-4.x-*"]:
    try:
        d=get(f"/_plugins/_ism/explain/{pat}")
        for idx,info in sorted(d.items()):
            if isinstance(info,dict):
                print(idx,"policy=",info.get("index.plugins.index_state_management.policy_id") or info.get("policy_id"),"state=", (info.get("state") or {}).get("name"))
    except Exception as e: print(pat,"ISM explain loi:",e)
try:
    for row in get("/_cat/indices/wazuh-*?format=json&bytes=mb&s=index"):
        print(row["index"],"docs=",row.get("docs.count"),"storeMB=",row.get("store.size"))
except Exception as e: print("cat indices loi:",e)
try:
    u=shutil.disk_usage("/raw"); print(f"dia /raw: tong {u.total//2**30}G dung {u.used//2**30}G trong {u.free//2**30}G ({u.used*100//u.total}%)")
except Exception as e: print("dia loi:",e)
