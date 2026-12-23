# C:\Program Files (x86)\ossec-agent\vtc-metric.ps1  (main-barrowa, Win 2012 R2)
# Ep dau cham thap phan bat ke locale, neu khong decoder/mapping vo nhu vu Mbps.
$ci = [System.Globalization.CultureInfo]::InvariantCulture
$cpu = (Get-Counter '\Processor(_Total)\% Processor Time').CounterSamples[0].CookedValue
$os  = Get-CimInstance Win32_OperatingSystem
$mem = 100 * (1 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize)
$d   = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
$disk = 100 * (1 - $d.FreeSpace / $d.Size)
"VTC_METRIC cpu_pct={0} mem_pct={1} disk_pct={2} load1=0.00" -f `
  $cpu.ToString('0.0',$ci), $mem.ToString('0.0',$ci), $disk.ToString('0.0',$ci)
