#!/bin/sh
# VTC_METRIC: cpu_pct (1s sample /proc/stat), mem_pct (MemAvailable), disk_pct (/), load1
read _ u1 n1 s1 i1 w1 q1 sq1 _ < /proc/stat
sleep 1
read _ u2 n2 s2 i2 w2 q2 sq2 _ < /proc/stat
awk -v u1=$u1 -v n1=$n1 -v s1=$s1 -v i1=$i1 -v w1=$w1 -v q1=$q1 -v sq1=$sq1 \
    -v u2=$u2 -v n2=$n2 -v s2=$s2 -v i2=$i2 -v w2=$w2 -v q2=$q2 -v sq2=$sq2 '
BEGIN{
  idle=(i2+w2)-(i1+w1); total=(u2+n2+s2+i2+w2+q2+sq2)-(u1+n1+s1+i1+w1+q1+sq1);
  cpu=(total>0)?100*(1-idle/total):0;
  while((getline line < "/proc/meminfo")>0){
    if(line ~ /^MemTotal:/){split(line,a," "); mt=a[2]}
    if(line ~ /^MemAvailable:/){split(line,a," "); ma=a[2]}
  }
  mem=(mt>0)?100*(1-ma/mt):0;
  getline load < "/proc/loadavg"; split(load,l," ");
  cmd="df -P / | tail -1"; cmd|getline d; split(d,df," "); gsub("%","",df[5]);
  printf "VTC_METRIC cpu_pct=%.1f mem_pct=%.1f disk_pct=%.1f load1=%.2f\n", cpu, mem, df[5], l[1];
}'
