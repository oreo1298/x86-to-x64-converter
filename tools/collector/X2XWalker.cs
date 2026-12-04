// X2XWalker.cs: filesystem manifest walker for the x2x fixture collector.
// Loaded by Collect-X2XFixture.ps1 via Add-Type, so it must compile with the
// C# 5 compiler that ships with .NET Framework 4.x (Windows PowerShell 5.1):
// no string interpolation, no ?. operator, no expression-bodied members.
//
// Enumerates with backup semantics (SeBackupPrivilege) so it sees directories
// that deny Administrators, records long + short (8.3) names, attributes,
// sizes, timestamps, file IDs (for hard-link grouping), reparse tags and
// targets, alternate data streams, PE header facts, version info and SHA-256.
// Output: one JSON object per line (JSONL), gzip-compressed.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace X2X
{
    public static class Priv
    {
        [StructLayout(LayoutKind.Sequential)]
        struct LUID { public uint Low; public int High; }
        [StructLayout(LayoutKind.Sequential)]
        struct TOKEN_PRIVILEGES { public uint Count; public LUID Luid; public uint Attr; }

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr tok);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool LookupPrivilegeValue(string sys, string name, out LUID luid);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool AdjustTokenPrivileges(IntPtr tok, bool disableAll, ref TOKEN_PRIVILEGES p, uint len, IntPtr prev, IntPtr retLen);
        [DllImport("kernel32.dll")]
        static extern IntPtr GetCurrentProcess();

        public static bool Enable(string name)
        {
            IntPtr tok;
            if (!OpenProcessToken(GetCurrentProcess(), 0x20 | 0x8, out tok)) return false;
            LUID luid;
            if (!LookupPrivilegeValue(null, name, out luid)) return false;
            TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
            tp.Count = 1; tp.Luid = luid; tp.Attr = 2; // SE_PRIVILEGE_ENABLED
            if (!AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;
            return Marshal.GetLastWin32Error() == 0;
        }
    }

    public class Walker
    {
        const uint GENERIC_READ = 0x80000000;
        const uint FILE_LIST_DIRECTORY = 0x1;
        const uint READ_CONTROL = 0x20000;
        const uint FILE_READ_ATTRIBUTES = 0x80;
        const uint SHARE_ALL = 0x7;
        const uint OPEN_EXISTING = 3;
        const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        const uint FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000;
        const int FileIdBothDirectoryRestartInfo = 11;
        const int FileIdBothDirectoryInfo = 10;
        const uint ATTR_DIRECTORY = 0x10;
        const uint ATTR_REPARSE = 0x400;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int cls, IntPtr buf, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr inBuf, uint inSize, IntPtr outBuf, uint outSize, out uint ret, IntPtr ov);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr FindFirstStreamW(string name, int level, IntPtr data, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool FindNextStreamW(IntPtr h, IntPtr data);
        [DllImport("kernel32.dll")]
        static extern bool FindClose(IntPtr h);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern uint GetSecurityInfo(SafeFileHandle h, int objType, uint secInfo, IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr sd);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr sd, uint rev, uint secInfo, out IntPtr str, IntPtr len);
        [DllImport("kernel32.dll")]
        static extern IntPtr LocalFree(IntPtr p);

        // Options
        public string Root;                 // e.g. "C:\\"
        public List<string> SkipPrefixes = new List<string>();     // relative, lower-case, e.g. "\\system volume information"
        public List<string> NoHashPrefixes = new List<string>();   // relative, lower-case, e.g. "\\windows\\winsxs"
        public bool Hashes = true;
        public bool Versions = true;
        public bool Streams = true;
        public bool DirSddl = true;
        public long MaxHashBytes = 1L << 30;

        // Stats
        public long Entries, Files, Dirs, Errors, HashedBytes;
        StreamWriter _out;
        Stopwatch _sw = new Stopwatch();
        public string ProgressFile;

        public void Run(string outGz)
        {
            _sw.Start();
            using (FileStream fs = new FileStream(outGz, FileMode.Create, FileAccess.Write))
            using (GZipStream gz = new GZipStream(fs, CompressionMode.Compress))
            using (StreamWriter w = new StreamWriter(gz, new UTF8Encoding(false)))
            {
                _out = w;
                w.NewLine = "\n";
                string root = Root.TrimEnd('\\');
                string rel0 = root.Length > 2 ? root.Substring(2) : "";
                Emit(rel0, true, 0x10, 0, 0, 0, 0, null, 0, null);
                Walk(root, rel0);
                w.Flush();
            }
        }

        bool Skipped(string rel, List<string> prefixes)
        {
            string l = rel.ToLowerInvariant();
            foreach (string p in prefixes)
                if (l == p || l.StartsWith(p + "\\")) return true;
            return false;
        }

        static string LongPath(string p)
        {
            if (p.StartsWith("\\\\?\\")) return p;
            return "\\\\?\\" + p;
        }

        void Walk(string absDir, string relDir)
        {
            SafeFileHandle h = CreateFileW(LongPath(absDir + "\\"), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, SHARE_ALL, IntPtr.Zero,
                OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (h.IsInvalid)
            {
                EmitError(relDir, "opendir", Marshal.GetLastWin32Error());
                return;
            }
            List<string[]> subdirs = new List<string[]>();
            int bufSize = 64 * 1024;
            IntPtr buf = Marshal.AllocHGlobal(bufSize);
            try
            {
                bool first = true;
                while (true)
                {
                    bool ok = GetFileInformationByHandleEx(h, first ? FileIdBothDirectoryRestartInfo : FileIdBothDirectoryInfo, buf, (uint)bufSize);
                    first = false;
                    if (!ok)
                    {
                        int err = Marshal.GetLastWin32Error();
                        if (err != 18) EmitError(relDir, "listdir", err); // 18 = ERROR_NO_MORE_FILES
                        break;
                    }
                    int off = 0;
                    while (true)
                    {
                        IntPtr e = new IntPtr(buf.ToInt64() + off);
                        int next = Marshal.ReadInt32(e, 0);
                        long ctime = Marshal.ReadInt64(e, 8);
                        long mtime = Marshal.ReadInt64(e, 24);
                        long size = Marshal.ReadInt64(e, 40);
                        uint attrs = (uint)Marshal.ReadInt32(e, 56);
                        int nameLen = Marshal.ReadInt32(e, 60);
                        uint eaSize = (uint)Marshal.ReadInt32(e, 64); // reparse tag when ATTR_REPARSE
                        int shortLen = Marshal.ReadByte(e, 68);
                        string shortName = shortLen > 0 ? Marshal.PtrToStringUni(new IntPtr(e.ToInt64() + 70), shortLen / 2) : null;
                        long fileId = Marshal.ReadInt64(e, 96);
                        string name = Marshal.PtrToStringUni(new IntPtr(e.ToInt64() + 104), nameLen / 2);
                        if (name != "." && name != "..")
                        {
                            string rel = relDir + "\\" + name;
                            if (!Skipped(rel, SkipPrefixes))
                            {
                                bool isDir = (attrs & ATTR_DIRECTORY) != 0;
                                uint tag = (attrs & ATTR_REPARSE) != 0 ? eaSize : 0;
                                string abs = absDir + "\\" + name;
                                Emit(rel, isDir, attrs, size, ctime, mtime, fileId, shortName, tag, abs);
                                if (isDir && tag == 0) subdirs.Add(new string[] { abs, rel });
                            }
                        }
                        if (next == 0) break;
                        off += next;
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
                h.Dispose();
            }
            foreach (string[] sd in subdirs) Walk(sd[0], sd[1]);
        }

        void EmitError(string rel, string op, int err)
        {
            Errors++;
            StringBuilder sb = new StringBuilder();
            sb.Append("{\"p\":"); J(sb, rel == "" ? "\\" : rel);
            sb.Append(",\"err\":"); J(sb, op + ":" + err + ":" + new Win32Exception(err).Message);
            sb.Append("}");
            _out.WriteLine(sb.ToString());
        }

        void Emit(string rel, bool isDir, uint attrs, long size, long ctime, long mtime, long fileId, string shortName, uint tag, string abs)
        {
            Entries++;
            if (isDir) Dirs++; else Files++;
            StringBuilder sb = new StringBuilder(256);
            sb.Append("{\"p\":"); J(sb, rel == "" ? "\\" : rel);
            sb.Append(",\"t\":\"").Append(isDir ? "d" : "f").Append("\"");
            sb.Append(",\"a\":").Append(attrs);
            if (!isDir) sb.Append(",\"s\":").Append(size);
            if (ctime != 0) sb.Append(",\"ct\":").Append(ctime);
            if (mtime != 0) sb.Append(",\"mt\":").Append(mtime);
            if (fileId != 0) sb.Append(",\"id\":\"").Append(fileId.ToString("x")).Append("\"");
            if (shortName != null) { sb.Append(",\"sn\":"); J(sb, shortName); }
            if (tag != 0)
            {
                sb.Append(",\"rt\":\"").Append(tag.ToString("x8")).Append("\"");
                string tgt = ReparseTarget(abs);
                if (tgt != null) { sb.Append(",\"rp\":"); J(sb, tgt); }
            }
            if (abs != null)
            {
                if (isDir && DirSddl && tag == 0 && !Skipped(rel, NoHashPrefixes))
                {
                    string sddl = Sddl(abs);
                    if (sddl != null) { sb.Append(",\"sd\":"); J(sb, sddl); }
                }
                if (!isDir && tag == 0)
                {
                    bool deep = !Skipped(rel, NoHashPrefixes);
                    if (Streams && deep) AppendStreams(sb, abs);
                    AppendFileFacts(sb, abs, rel, size, deep);
                }
            }
            sb.Append("}");
            _out.WriteLine(sb.ToString());
            if (ProgressFile != null && Entries % 5000 == 0)
            {
                try { File.WriteAllText(ProgressFile, Entries + " entries, " + Errors + " errors, " + (HashedBytes >> 20) + " MiB hashed, " + _sw.Elapsed + " " + rel); }
                catch (Exception) { }
            }
        }

        string ReparseTarget(string abs)
        {
            SafeFileHandle h = CreateFileW(LongPath(abs), FILE_READ_ATTRIBUTES, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (h.IsInvalid) return null;
            IntPtr buf = Marshal.AllocHGlobal(16384);
            try
            {
                uint ret;
                if (!DeviceIoControl(h, 0x000900A8, IntPtr.Zero, 0, buf, 16384, out ret, IntPtr.Zero)) return null; // FSCTL_GET_REPARSE_POINT
                uint tag = (uint)Marshal.ReadInt32(buf, 0);
                if (tag == 0xA0000003 || tag == 0xA000000C) // mount point / symlink
                {
                    int subOff = Marshal.ReadInt16(buf, 8);
                    int subLen = Marshal.ReadInt16(buf, 10);
                    int pathBase = tag == 0xA000000C ? 20 : 16;
                    return Marshal.PtrToStringUni(new IntPtr(buf.ToInt64() + pathBase + subOff), subLen / 2);
                }
                return null;
            }
            finally { Marshal.FreeHGlobal(buf); h.Dispose(); }
        }

        string Sddl(string abs)
        {
            SafeFileHandle h = CreateFileW(LongPath(abs), READ_CONTROL, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (h.IsInvalid) return null;
            try
            {
                IntPtr sd;
                uint si = 0x1 | 0x2 | 0x4; // owner, group, dacl
                if (GetSecurityInfo(h, 1, si, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sd) != 0) return null;
                IntPtr str;
                string res = null;
                if (ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, si, out str, IntPtr.Zero))
                {
                    res = Marshal.PtrToStringUni(str);
                    LocalFree(str);
                }
                LocalFree(sd);
                return res;
            }
            finally { h.Dispose(); }
        }

        void AppendStreams(StringBuilder sb, string abs)
        {
            // WIN32_FIND_STREAM_DATA: LARGE_INTEGER StreamSize; WCHAR cStreamName[MAX_PATH + 36]
            int size = 8 + 2 * (260 + 36);
            IntPtr data = Marshal.AllocHGlobal(size);
            try
            {
                IntPtr h = FindFirstStreamW(LongPath(abs), 0, data, 0);
                if (h == new IntPtr(-1)) return;
                List<string> names = new List<string>();
                do
                {
                    long ssize = Marshal.ReadInt64(data, 0);
                    string sname = Marshal.PtrToStringUni(new IntPtr(data.ToInt64() + 8));
                    if (sname != "::$DATA") names.Add(sname + "=" + ssize);
                } while (FindNextStreamW(h, data));
                FindClose(h);
                if (names.Count > 0)
                {
                    sb.Append(",\"ads\":[");
                    for (int i = 0; i < names.Count; i++) { if (i > 0) sb.Append(","); J(sb, names[i]); }
                    sb.Append("]");
                }
            }
            finally { Marshal.FreeHGlobal(data); }
        }

        static readonly string[] PeExt = { ".exe", ".dll", ".sys", ".ocx", ".cpl", ".drv", ".scr", ".ax", ".acm", ".tsp", ".efi", ".mui", ".com", ".mun", ".winmd", ".tlb", ".olb", ".vxd", ".386", ".pif" };

        void AppendFileFacts(StringBuilder sb, string abs, string rel, long size, bool deep)
        {
            string ext = Path.GetExtension(rel).ToLowerInvariant();
            bool peCandidate = Array.IndexOf(PeExt, ext) >= 0;
            bool doHash = Hashes && deep && size <= MaxHashBytes;
            if (!peCandidate && !doHash) return;
            SafeFileHandle h = CreateFileW(LongPath(abs), GENERIC_READ, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN, IntPtr.Zero);
            if (h.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                sb.Append(",\"rerr\":").Append(err);
                Errors++;
                return;
            }
            try
            {
                using (FileStream fs = new FileStream(h, FileAccess.Read, 1 << 16))
                {
                    if (peCandidate)
                    {
                        byte[] head = new byte[4096];
                        int n = fs.Read(head, 0, head.Length);
                        AppendExeHeader(sb, head, n);
                        fs.Seek(0, SeekOrigin.Begin);
                    }
                    if (doHash)
                    {
                        using (SHA256 sha = SHA256.Create())
                        {
                            byte[] hash = sha.ComputeHash(fs);
                            HashedBytes += size;
                            sb.Append(",\"h\":\"").Append(Hex(hash)).Append("\"");
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                sb.Append(",\"rex\":"); J(sb, ex.GetType().Name);
                Errors++;
            }
            if (peCandidate && Versions && deep)
            {
                try
                {
                    FileVersionInfo vi = FileVersionInfo.GetVersionInfo(abs);
                    if (vi.FileVersion != null || vi.ProductName != null)
                    {
                        sb.Append(",\"vi\":{");
                        sb.Append("\"fv\":"); J(sb, vi.FileVersion);
                        sb.Append(",\"pv\":"); J(sb, vi.ProductVersion);
                        sb.Append(",\"co\":"); J(sb, vi.CompanyName);
                        sb.Append(",\"pn\":"); J(sb, vi.ProductName);
                        sb.Append(",\"fd\":"); J(sb, vi.FileDescription);
                        sb.Append(",\"on\":"); J(sb, vi.OriginalFilename);
                        sb.Append("}");
                    }
                }
                catch (Exception) { }
            }
        }

        // Executable header classification. Mirrors x2x/core/exefmt.py.
        static void AppendExeHeader(StringBuilder sb, byte[] b, int n)
        {
            if (n < 2) return;
            if (b[0] != 'M' || b[1] != 'Z')
            {
                return; // .COM files are classified by extension on the Python side
            }
            if (n < 0x40) { sb.Append(",\"exe\":\"mz\""); return; }
            int lfanew = BitConverter.ToInt32(b, 0x3c);
            int relocOff = BitConverter.ToUInt16(b, 0x18);
            if (lfanew <= 0 || lfanew + 4 > n)
            {
                sb.Append(",\"exe\":\"").Append(relocOff < 0x40 ? "mz" : "mz?").Append("\"");
                return;
            }
            if (b[lfanew] == 'P' && b[lfanew + 1] == 'E' && b[lfanew + 2] == 0 && b[lfanew + 3] == 0)
            {
                if (lfanew + 24 + 2 > n) { sb.Append(",\"exe\":\"pe\""); return; }
                ushort machine = BitConverter.ToUInt16(b, lfanew + 4);
                ushort chars = BitConverter.ToUInt16(b, lfanew + 22);
                int opt = lfanew + 24;
                ushort magic = BitConverter.ToUInt16(b, opt);
                sb.Append(",\"exe\":\"pe\",\"mach\":").Append(machine).Append(",\"pech\":").Append(chars).Append(",\"pemagic\":").Append(magic);
                int subsysOff = opt + 68;
                if (subsysOff + 2 <= n) sb.Append(",\"subsys\":").Append(BitConverter.ToUInt16(b, subsysOff));
                int ddBase = opt + (magic == 0x20b ? 112 : 96);
                int clrOff = ddBase + 14 * 8;
                if (clrOff + 8 <= n && BitConverter.ToUInt32(b, clrOff) != 0) sb.Append(",\"clr\":true");
                return;
            }
            string sig = Encoding.ASCII.GetString(b, lfanew, 2);
            if (sig == "NE" || sig == "LE" || sig == "LX" || sig == "W3" || sig == "W4") { sb.Append(",\"exe\":\"").Append(sig.ToLowerInvariant()).Append("\""); return; }
            sb.Append(",\"exe\":\"mz\"");
        }

        static string Hex(byte[] h)
        {
            StringBuilder sb = new StringBuilder(h.Length * 2);
            foreach (byte x in h) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }

        public static void J(StringBuilder sb, string s)
        {
            if (s == null) { sb.Append("null"); return; }
            sb.Append('"');
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20 || (c >= 0xD800 && c <= 0xDFFF)) sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }
    }
}
