import os,urllib.request,base64,json
base=os.environ.get("DASHBOARD_URL","http://wazuh.dashboard:5601")
user=os.environ.get("INDEXER_USERNAME","admin"); pw=os.environ["INDEXER_PASSWORD"]
auth="Basic "+base64.b64encode(f"{user}:{pw}".encode()).decode()
def call(method,path,body=None):
    req=urllib.request.Request(base+path,data=json.dumps(body).encode() if body else None,method=method,headers={"Content-Type":"application/json","osd-xsrf":"true","Authorization":auth})
    return json.load(urllib.request.urlopen(req))
for pat in ["wazuh-archives","wazuh-alerts"]:
 obj=call("GET","/api/saved_objects/index-pattern/"+pat)
 attrs=obj["attributes"]; fields=json.loads(attrs.get("fields","[]"))
 fields=[f for f in fields if f.get("name") not in ("data.switch.in_mbps_num","data.switch.out_mbps_num")]
 attrs["fields"]=json.dumps(fields)
 print(pat,call("PUT","/api/saved_objects/index-pattern/"+pat+"?overwrite=true",{"attributes":attrs}).get("id"))
