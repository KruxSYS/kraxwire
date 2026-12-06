# Dump all committed, readable memory regions of one process to a single file (+ index).
# Skips regions that cannot be read (anti-dump guard pages). For string extraction only.
param([Parameter(Mandatory)][int]$ProcessId, [Parameter(Mandatory)][string]$Out)
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
public static class RegionDump {
  [StructLayout(LayoutKind.Sequential)]
  public struct MBI { public IntPtr BaseAddress; public IntPtr AllocationBase; public uint AllocationProtect; public ushort PartitionId;
    public IntPtr RegionSize; public uint State; public uint Protect; public uint Type; }
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint a, bool i, int pid);
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI mbi, IntPtr len);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  public static string Run(int pid, string outPath) {
    IntPtr h = OpenProcess(0x0410, false, pid); // QUERY_INFORMATION | VM_READ
    if (h == IntPtr.Zero) return "OpenProcess failed " + Marshal.GetLastWin32Error();
    long addr = 0, total = 0; int ok = 0, bad = 0;
    using (var fs = new FileStream(outPath, FileMode.Create))
    using (var idx = new StreamWriter(outPath + ".idx")) {
      MBI m;
      while (VirtualQueryEx(h, new IntPtr(addr), out m, new IntPtr(Marshal.SizeOf(typeof(MBI)))) != IntPtr.Zero) {
        long size = m.RegionSize.ToInt64();
        bool readable = m.State == 0x1000 && (m.Protect & 0x100) == 0 && (m.Protect & 0x01) == 0 && m.Protect != 0;
        if (readable && size < (512L << 20)) {
          var buf = new byte[size]; IntPtr rd;
          if (ReadProcessMemory(h, m.BaseAddress, buf, new IntPtr(size), out rd) && rd.ToInt64() > 0) {
            idx.WriteLine("{0:x} {1:x} {2:x} prot={3:x} type={4:x}", fs.Position, m.BaseAddress.ToInt64(), rd.ToInt64(), m.Protect, m.Type);
            fs.Write(buf, 0, (int)rd.ToInt64()); total += rd.ToInt64(); ok++;
          } else bad++;
        }
        long next = m.BaseAddress.ToInt64() + size;
        if (next <= addr) break; addr = next;
      }
    }
    CloseHandle(h);
    return string.Format("regions ok={0} unreadable={1} bytes={2}", ok, bad, total);
  }
}
'@
[RegionDump]::Run($ProcessId, $Out)
