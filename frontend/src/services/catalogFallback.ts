import type { MetricMeta } from '../types/api';

export const STATIC_METRICS_CATALOG: MetricMeta[] = [
  // CPU
  { key: 'cpu.percent_total', label: 'CPU Total', category: 'cpu', unit: '%', is_counter: false, rate_unit: null, description: 'Total CPU utilization percentage across all cores', is_supported_by_os: true },
  { key: 'cpu.percent_max_core', label: 'CPU Max Core', category: 'cpu', unit: '%', is_counter: false, rate_unit: null, description: 'Utilization of the most heavily loaded CPU core', is_supported_by_os: true },
  { key: 'cpu.percent_min_core', label: 'CPU Min Core', category: 'cpu', unit: '%', is_counter: false, rate_unit: null, description: 'Utilization of the least loaded CPU core', is_supported_by_os: true },
  { key: 'cpu.count_logical', label: 'Logical Cores', category: 'cpu', unit: 'cores', is_counter: false, rate_unit: null, description: 'Number of logical CPU processing units', is_supported_by_os: true },
  { key: 'cpu.user_percent', label: 'CPU User %', category: 'cpu', unit: '%', is_counter: false, rate_unit: null, description: 'Percentage of time spent in user space processes', is_supported_by_os: true },
  { key: 'cpu.system_percent', label: 'CPU System %', category: 'cpu', unit: '%', is_counter: false, rate_unit: null, description: 'Percentage of time spent in kernel/system mode', is_supported_by_os: true },
  { key: 'cpu.idle_percent', label: 'CPU Idle %', category: 'cpu', unit: '%', is_counter: false, rate_unit: null, description: 'Percentage of time CPU was completely idle', is_supported_by_os: true },
  { key: 'cpu.freq_mhz', label: 'CPU Frequency', category: 'cpu', unit: 'MHz', is_counter: false, rate_unit: null, description: 'Current operating CPU clock frequency', is_supported_by_os: true },
  { key: 'cpu.ctx_switches_delta', label: 'Context Switches', category: 'cpu', unit: 'switches', is_counter: true, rate_unit: 'switches/sec', description: 'Context switches between threads and processes', is_supported_by_os: true },
  { key: 'cpu.interrupts_delta', label: 'Hardware Interrupts', category: 'cpu', unit: 'interrupts', is_counter: true, rate_unit: 'interrupts/sec', description: 'Hardware interrupts serviced by CPU', is_supported_by_os: true },
  { key: 'cpu.syscalls_delta', label: 'System Calls', category: 'cpu', unit: 'calls', is_counter: true, rate_unit: 'calls/sec', description: 'System calls executed by kernel', is_supported_by_os: true },

  // Memory & Swap
  { key: 'mem.percent', label: 'RAM Usage', category: 'mem', unit: '%', is_counter: false, rate_unit: null, description: 'Physical RAM memory utilization percentage', is_supported_by_os: true },
  { key: 'mem.total', label: 'RAM Total', category: 'mem', unit: 'bytes', is_counter: false, rate_unit: null, description: 'Total installed physical memory capacity', is_supported_by_os: true },
  { key: 'mem.available', label: 'RAM Available', category: 'mem', unit: 'bytes', is_counter: false, rate_unit: null, description: 'Memory immediately available for allocation', is_supported_by_os: true },
  { key: 'mem.used', label: 'RAM Used', category: 'mem', unit: 'bytes', is_counter: false, rate_unit: null, description: 'Memory currently in active use', is_supported_by_os: true },
  { key: 'swap.used', label: 'Swap Used', category: 'swap', unit: 'bytes', is_counter: false, rate_unit: null, description: 'Swap space currently allocated', is_supported_by_os: true },
  { key: 'swap.percent', label: 'Swap Usage', category: 'swap', unit: '%', is_counter: false, rate_unit: null, description: 'Swap memory utilization percentage', is_supported_by_os: true },
  { key: 'swap.sin_delta', label: 'Swap In Delta', category: 'swap', unit: 'bytes', is_counter: true, rate_unit: 'bytes/sec', description: 'Bytes paged in from disk swap', is_supported_by_os: true },
  { key: 'swap.sout_delta', label: 'Swap Out Delta', category: 'swap', unit: 'bytes', is_counter: true, rate_unit: 'bytes/sec', description: 'Bytes paged out to disk swap', is_supported_by_os: true },

  // Disk & Disk I/O
  { key: 'disk.usage_percent_root', label: 'Disk Usage', category: 'disk', unit: '%', is_counter: false, rate_unit: null, description: 'Root filesystem storage capacity used', is_supported_by_os: true },
  { key: 'disk.free_bytes_total', label: 'Disk Free', category: 'disk', unit: 'bytes', is_counter: false, rate_unit: null, description: 'Available storage bytes on root drive', is_supported_by_os: true },
  { key: 'diskio.read_bytes_delta', label: 'Disk Read Rate', category: 'diskio', unit: 'bytes', is_counter: true, rate_unit: 'bytes/sec', description: 'Bytes read from disk storage', is_supported_by_os: true },
  { key: 'diskio.write_bytes_delta', label: 'Disk Write Rate', category: 'diskio', unit: 'bytes', is_counter: true, rate_unit: 'bytes/sec', description: 'Bytes written to disk storage', is_supported_by_os: true },
  { key: 'diskio.read_count_delta', label: 'Disk Read Ops', category: 'diskio', unit: 'ops', is_counter: true, rate_unit: 'ops/sec', description: 'Physical disk read operations', is_supported_by_os: true },
  { key: 'diskio.write_count_delta', label: 'Disk Write Ops', category: 'diskio', unit: 'ops', is_counter: true, rate_unit: 'ops/sec', description: 'Physical disk write operations', is_supported_by_os: true },

  // Network
  { key: 'net.bytes_sent_delta', label: 'Net TX Throughput', category: 'net', unit: 'bytes', is_counter: true, rate_unit: 'bytes/sec', description: 'Bytes transmitted over network interfaces', is_supported_by_os: true },
  { key: 'net.bytes_recv_delta', label: 'Net RX Throughput', category: 'net', unit: 'bytes', is_counter: true, rate_unit: 'bytes/sec', description: 'Bytes received across network interfaces', is_supported_by_os: true },
  { key: 'net.packets_sent_delta', label: 'Net TX Packets', category: 'net', unit: 'packets', is_counter: true, rate_unit: 'packets/sec', description: 'Packets transmitted over network', is_supported_by_os: true },
  { key: 'net.packets_recv_delta', label: 'Net RX Packets', category: 'net', unit: 'packets', is_counter: true, rate_unit: 'packets/sec', description: 'Packets received from network', is_supported_by_os: true },
  { key: 'net.err_in_delta', label: 'Net RX Errors', category: 'net', unit: 'errors', is_counter: true, rate_unit: 'errors/sec', description: 'Inbound packet errors detected', is_supported_by_os: true },
  { key: 'net.err_out_delta', label: 'Net TX Errors', category: 'net', unit: 'errors', is_counter: true, rate_unit: 'errors/sec', description: 'Outbound packet transmission errors', is_supported_by_os: true },

  // Sockets & Connections
  { key: 'conn.established', label: 'TCP Established', category: 'conn', unit: 'sockets', is_counter: false, rate_unit: null, description: 'Active TCP connections in ESTABLISHED state', is_supported_by_os: true },
  { key: 'conn.time_wait', label: 'TCP Time Wait', category: 'conn', unit: 'sockets', is_counter: false, rate_unit: null, description: 'TCP sockets in TIME_WAIT state', is_supported_by_os: true },
  { key: 'conn.close_wait', label: 'TCP Close Wait', category: 'conn', unit: 'sockets', is_counter: false, rate_unit: null, description: 'TCP sockets in CLOSE_WAIT state', is_supported_by_os: true },
  { key: 'conn.listen', label: 'TCP Listening', category: 'conn', unit: 'sockets', is_counter: false, rate_unit: null, description: 'Listening server sockets', is_supported_by_os: true },

  // Processes
  { key: 'proc.total', label: 'Total Processes', category: 'proc', unit: 'procs', is_counter: false, rate_unit: null, description: 'Total process table entries on system', is_supported_by_os: true },
  { key: 'proc.running', label: 'Running Processes', category: 'proc', unit: 'procs', is_counter: false, rate_unit: null, description: 'Processes actively executing on CPU', is_supported_by_os: true },
  { key: 'proc.threads', label: 'Total Threads', category: 'proc', unit: 'threads', is_counter: false, rate_unit: null, description: 'Total operating system threads', is_supported_by_os: true },

  // Graphics card
  { key: 'gpu.temp_c', label: 'GPU Temperature', category: 'gpu', unit: '°C', is_counter: false, rate_unit: null, description: 'Graphics card core temperature', is_supported_by_os: true },
  { key: 'gpu.util_pct', label: 'GPU Load', category: 'gpu', unit: '%', is_counter: false, rate_unit: null, description: 'Graphics card utilization', is_supported_by_os: true },
  { key: 'gpu.power_w', label: 'GPU Power', category: 'gpu', unit: 'W', is_counter: false, rate_unit: null, description: 'Graphics card power draw', is_supported_by_os: true },
  { key: 'gpu.mem_used_pct', label: 'GPU Memory Used', category: 'gpu', unit: '%', is_counter: false, rate_unit: null, description: 'Graphics memory in use', is_supported_by_os: true },

  // System & Sensors
  { key: 'sys.uptime_s', label: 'Uptime', category: 'sys', unit: 'sec', is_counter: false, rate_unit: null, description: 'Operating system running uptime in seconds', is_supported_by_os: true },
  { key: 'sys.battery_percent', label: 'Battery %', category: 'sys', unit: '%', is_counter: false, rate_unit: null, description: 'Battery charge level percentage', is_supported_by_os: true },
  { key: 'sys.temp_mean_c', label: 'CPU Temp Mean', category: 'sys', unit: '°C', is_counter: false, rate_unit: null, description: 'Mean core hardware temperature (Linux/macOS)', is_supported_by_os: false },
];
