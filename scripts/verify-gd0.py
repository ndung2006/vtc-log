import subprocess,sys
steps=[("mapping","check-mapping.py"),("template","apply-index-template.py"),("scripted","add-scripted-fields.py"),("dashboard","create-gd0-dashboard.py"),("check-mbps","check-mbps.py")]
for name,script in steps:
 r=subprocess.run([sys.executable,"/opt/vtc-log/scripts/"+script],capture_output=True,text=True)
 ok=r.returncode==0 and "Unsupported script value" not in r.stdout and "script_exception" not in r.stdout
 print(name,"DAT" if ok else "LOI")
 print((r.stdout+r.stderr)[-1000:])
