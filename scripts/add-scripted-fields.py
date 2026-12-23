import os,urllib.request,base64,json
base=os.environ.get("DASHBOARD_URL","http://wazuh.dashboard:5601")
user=os.environ.get("INDEXER_USERNAME","admin"); pw=os.environ["INDEXER_PASSWORD"]
auth="Basic "+base64.b64encode(f"{user}:{pw}".encode()).decode()
def call(method,path,body=None):
    req=urllib.request.Request(base+path,data=json.dumps(body).encode() if body else None,method=method,headers={"Content-Type":"application/json","osd-xsrf":"true","Authorization":auth})
    return json.load(urllib.request.urlopen(req))
obj=call("GET","/api/saved_objects/index-pattern/wazuh-archives")
attrs=obj["attributes"]; fields=json.loads(attrs.get("fields","[]"))
for name,src in [("data.switch.in_mbps_num","data.switch.in_mbps"),("data.switch.out_mbps_num","data.switch.out_mbps")]:
    fields=[f for f in fields if f.get("name")!=name]
    # Index cu: in_mbps la text+keyword. Index moi (template float): khong co .keyword.
    # Script phai xu ly ca hai, neu khong panel loi/rong khi index qua ngay (00:00 UTC).
    painless=(f"String f='{src}'; String k=f+'.keyword'; "
              f"if(doc.containsKey(k)&&doc[k].size()>0){{return Double.parseDouble(doc[k].value);}} "
              f"if(doc.containsKey(f)&&doc[f].size()>0){{def x=doc[f].value; if(x instanceof String){{return Double.parseDouble((String)x);}} return ((Number)x).doubleValue();}} return 0.0;")
    fields.append({"name":name,"type":"number","count":0,"scripted":True,"searchable":True,"aggregatable":True,"readFromDocValues":False,"script":{"lang":"painless","source":painless}})
attrs["fields"]=json.dumps(fields)
print(call("PUT","/api/saved_objects/index-pattern/wazuh-archives?overwrite=true",{"attributes":attrs}).get("id"))
