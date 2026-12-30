using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Automation;

// Windows 11 UIA helper for GeminiDock (C# 5 compatible, compiles with Framework 4.x csc.exe).
// Zero external dependencies; mirrors ax_helper.swift JSON CLI contract.
namespace GeminiDockWinHelper {
    class Program {
        // Win32 constants
        const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;
        const uint DETACHED_PROCESS = 0x00000008;
        const uint CREATE_BREAKAWAY_FROM_JOB = 0x01000000;
        const uint SW_SHOWMINNOACTIVE = 7;
        const uint WM_CLOSE = 0x0010;
        const uint DESKTOP_READOBJECTS = 0x0001;
        const int UOI_NAME = 2;
        const uint SPI_GETSCREENSAVERRUNNING = 0x0072;
        const uint ES_CONTINUOUS = 0x80000000;
        const uint ES_SYSTEM_REQUIRED = 0x00000001;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct STARTUPINFO {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct PROCESS_INFORMATION {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CreateProcessW(
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation
        );

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll")]
        static extern uint SetThreadExecutionState(uint esFlags);

        [DllImport("user32.dll")]
        static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        static extern bool IsIconic(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll")]
        static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll")]
        static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll")]
        static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern bool GetUserObjectInformation(IntPtr hObj, int nIndex, StringBuilder pvInfo, int nLength, out int lpnLengthNeeded);

        [DllImport("user32.dll")]
        static extern bool SystemParametersInfo(uint uiAction, uint uiParam, ref bool pvParam, uint fWinIni);

        delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
        [DllImport("user32.dll")]
        static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024 };

        // L3 deny patterns (mirrors win_backend.py defense-in-depth)
        static readonly KeyValuePair<string, Regex>[] L3Patterns = new KeyValuePair<string, Regex>[] {
            new KeyValuePair<string, Regex>("git_destructive_or_remote",
                new Regex(@"\bgit(?:\.exe)?\s+(?:(?:--?[a-zA-Z0-9-]+(?:=[^\s""']+|\s+(?!push\b|reset\b|rebase\b|clean\b|checkout\b|restore\b|branch\b|tag\b)[^\s""']+)?)\s+)*(?:(?:push|reset|rebase|clean|branch\s+(?:-[dD]|--delete)|tag\s+-d)\b|(?:checkout\s+(?:--force|-f|--|\.)|restore\s+(?:--staged\s+)?\.)(?=$|[\s""';&|]))", RegexOptions.IgnoreCase)),
            new KeyValuePair<string, Regex>("destructive_file_or_system_op",
                new Regex(@"(?:\brm\s+-[a-z]*[rf][a-z]*\b|\bremove-item\b|\bri\s+-|\b(?:del|erase)(?:\s+|/[a-z])|\brmdir\b|\brd\s+/s|\bformat-volume\b|\bdiskpart\b|\breg\s+(?:delete|add)\b|\bicacls\b|\btakeown\b|\bschtasks\b|\bnet\s+user\b|\bshutdown\b|\brestart-computer\b|\binvoke-expression\b|\biex\b|\bsetx\b)", RegexOptions.IgnoreCase)),
            new KeyValuePair<string, Regex>("sensitive_target",
                new Regex(@"(?:\.env(?:\.[a-z0-9_-]+)?\b|keystore|\bcredentials\b|\bid_rsa\b|\bid_ed25519\b|\.gemini[/\\]config|appdata[/\\]local[/\\]google[/\\]gemini[/\\]config|c:[/\\]windows|\bsystem32\b)", RegexOptions.IgnoreCase)),
            new KeyValuePair<string, Regex>("relative_path_traversal",
                new Regex(@"(?:^|[\s""'=:,;\\/])(?:\.\.(?:[/\\]|$))")),
            new KeyValuePair<string, Regex>("unc_path_outside_scope",
                new Regex(@"\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$ -]+"))
        };

        const int MaxCardTextLen = 16384;
        static readonly Regex QuotedPathRe = new Regex(@"""([A-Za-z]:[\\/][^""]+)""|'([A-Za-z]:[\\/][^']+)'");
        static readonly Regex UnquotedDrivePathRe = new Regex(@"[A-Za-z]:[\\/][^\s""'<>|,;)]+");
        static readonly Regex CardContextHintRe = new Regex(@"(?:run|command|execute|edit|write|read|python|pytest|unittest|git|npm|node|執行|指令|檔案|讀取|寫入|修改|[\\/:])", RegexOptions.IgnoreCase);
        static readonly Regex ConvIdRe = new Regex(@"/app/([A-Za-z0-9_\-\.]+)");
        static readonly Regex ModelTierZhRe = new Regex(@"目前為「([^」]+)」模式");
        static readonly Regex ModelTierEnRe = new Regex(@"currently\s+(?:in|using)?\s*([A-Za-z0-9 \-\.]+?)(?:\s+mode)?$", RegexOptions.IgnoreCase);

        static bool IsComposerEmptyOrPlaceholder(string raw) {
            if (string.IsNullOrWhiteSpace(raw)) return true;
            string norm = Regex.Replace(raw.Replace('\u00a0', ' ').Trim(), @"\s+", " ");
            string[] placeholders = new string[] {
                "提出後續問題",
                "問問 Gemini",
                "Ask Gemini",
                "問 Gemini",
                "詢問 Gemini",
                "回覆 Gemini",
                "追問 Gemini",
                "繼續提問",
                "Reply to Gemini",
                "Ask a follow-up",
                "請輸入 Gemini 提示詞",
                "Enter a prompt for Gemini",
                "Enter a prompt",
                "问问 Gemini",
                "请输入 Gemini 提示词",
                "在此輸入提示詞",
                "輸入提示詞"
            };
            foreach (string ph in placeholders) {
                if (string.Equals(norm, ph, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        static void EmitAndExit(Dictionary<string, object> res) {
            int code = 0;
            if (res.ContainsKey("code") && res["code"] is int) {
                code = (int)res["code"];
            }
            Console.WriteLine(Json.Serialize(res));
            Console.Out.Flush();
            Environment.Exit(code);
        }

        static Dictionary<string, object> MakeResult(bool ok, int code) {
            var d = new Dictionary<string, object>();
            d["ok"] = ok;
            d["code"] = code;
            return d;
        }

        static Dictionary<string, object> ErrorResult(int code, string msg) {
            var d = MakeResult(false, code);
            d["error"] = msg;
            return d;
        }

        static List<string> GetAllArgValues(string[] args, string flag) {
            var outList = new List<string>();
            for (int i = 0; i < args.Length - 1; i++) {
                if (args[i] == flag) {
                    outList.Add(args[i + 1]);
                    i++;
                }
            }
            return outList;
        }

        static List<string> ListSidebarConvIds(AutomationElement doc) {
            var ids = new List<string>();
            var sidebar = FindSidebarRecentGroup(doc);
            if (sidebar == null) return ids;
            var links = FindAllDescendants(sidebar, 10, 80, delegate(AutomationElement el) {
                return IsControlType(el, ControlType.Hyperlink);
            });
            foreach (var l in links) {
                string cid = ExtractConvIdFromElement(l);
                if (!string.IsNullOrEmpty(cid) && !ids.Contains(cid)) ids.Add(cid);
            }
            return ids;
        }

        static string GetArg(string[] args, string flag, string defVal) {
            for (int i = 0; i < args.Length - 1; i++) {
                if (args[i] == flag) return args[i + 1];
            }
            return defVal;
        }

        static bool HasFlag(string[] args, string flag) {
            for (int i = 0; i < args.Length; i++) {
                if (args[i] == flag) return true;
            }
            return false;
        }

        static string CanonicalPath(string raw) {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            try {
                string full = Path.GetFullPath(raw.Trim());
                if (full.Length > 3 && (full.EndsWith("\\") || full.EndsWith("/"))) {
                    full = full.TrimEnd('\\', '/');
                }
                if (full.Length >= 2 && full[1] == ':') {
                    full = char.ToUpperInvariant(full[0]) + full.Substring(1);
                }
                return full;
            } catch {
                return raw.Trim();
            }
        }

        static bool PathsEqual(string a, string b) {
            return string.Equals(CanonicalPath(a), CanonicalPath(b), StringComparison.OrdinalIgnoreCase);
        }

        static bool IsSubpath(string target, string root) {
            string t = CanonicalPath(target);
            string r = CanonicalPath(root);
            if (string.IsNullOrEmpty(t) || string.IsNullOrEmpty(r)) return false;
            if (string.Equals(t, r, StringComparison.OrdinalIgnoreCase)) return true;
            if (!r.EndsWith("\\")) r = r + "\\";
            return t.StartsWith(r, StringComparison.OrdinalIgnoreCase);
        }

        static bool IsAllowedMountRoot(string path) {
            if (string.IsNullOrWhiteSpace(path)) return false;
            string canon = CanonicalPath(path);
            try {
                DirectoryInfo di = new DirectoryInfo(canon);
                if (di.Parent == null) return false; // drive root like C:\, A:\
            } catch {
                return false;
            }
            var forbidden = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string[] keys = new string[] { "USERPROFILE", "PUBLIC", "WINDIR", "SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "TEMP", "TMP" };
            foreach (string k in keys) {
                string v = Environment.GetEnvironmentVariable(k);
                if (!string.IsNullOrWhiteSpace(v)) forbidden.Add(CanonicalPath(v));
            }
            string userProfile = Environment.GetEnvironmentVariable("USERPROFILE");
            if (!string.IsNullOrWhiteSpace(userProfile)) {
                try {
                    DirectoryInfo p = new DirectoryInfo(userProfile).Parent;
                    if (p != null) forbidden.Add(CanonicalPath(p.FullName));
                } catch {}
            }
            return !forbidden.Contains(canon);
        }

        static bool IsBenignRuntimePath(string path) {
            string norm = CanonicalPath(path.Replace('/', '\\')).ToLowerInvariant();
            if (!norm.EndsWith(".exe") && !norm.EndsWith(".dll")) return false;
            return norm.StartsWith(@"c:\program files\")
                || norm.StartsWith(@"c:\program files (x86)\")
                || norm.StartsWith(@"c:\windows\microsoft.net\");
        }

        static bool IsPathAllowed(string candidate, string allowedRoot) {
            string cand = (candidate ?? "").Trim().TrimEnd('.', ':').Replace('/', '\\');
            if (string.IsNullOrEmpty(cand)) return true;
            if (IsBenignRuntimePath(cand)) return true;
            return IsSubpath(cand, allowedRoot);
        }

        static string ClassifyConfirmationCard(string cardText, string allowedRoot, out string reason) {
            string text = cardText == null ? "" : cardText.Trim();
            if (string.IsNullOrEmpty(text)) {
                reason = "empty_or_unreadable_card";
                return "block_l3";
            }
            if (text.Length > MaxCardTextLen) {
                reason = "card_text_too_long";
                return "block_l3";
            }
            if (string.IsNullOrWhiteSpace(allowedRoot)) {
                reason = "missing_mount_root";
                return "block_l3";
            }
            foreach (var kv in L3Patterns) {
                if (kv.Value.IsMatch(text)) {
                    reason = kv.Key;
                    return "block_l3";
                }
            }
            string canonRoot = CanonicalPath(allowedRoot);
            foreach (Match qm in QuotedPathRe.Matches(text)) {
                string qpath = !string.IsNullOrEmpty(qm.Groups[1].Value) ? qm.Groups[1].Value : qm.Groups[2].Value;
                if (!IsPathAllowed(qpath, canonRoot)) {
                    reason = "path_outside_mount_root";
                    return "block_l3";
                }
            }
            string remaining = QuotedPathRe.Replace(text, " ");
            string[] rootVariants = new string[] { canonRoot, canonRoot.Replace('\\', '/') };
            foreach (string rv in rootVariants) {
                string esc = Regex.Escape(rv);
                remaining = Regex.Replace(remaining, esc + @"(?=[\\/\s""'<>|,;)]|$)(?:[\\/][^\s""'<>|,;)]*)?", " ", RegexOptions.IgnoreCase);
            }
            string[] benignPrefixes = new string[] { @"C:\Program Files", @"C:\Program Files (x86)", @"C:\Windows\Microsoft.NET" };
            foreach (string bp in benignPrefixes) {
                string bpEsc = Regex.Escape(bp);
                string bpSlashEsc = Regex.Escape(bp.Replace('\\', '/'));
                remaining = Regex.Replace(remaining, bpEsc + @"[\\/][^\s""'<>|,;)]+\.(?:exe|dll)\b", " ", RegexOptions.IgnoreCase);
                remaining = Regex.Replace(remaining, bpSlashEsc + @"[\\/][^\s""'<>|,;)]+\.(?:exe|dll)\b", " ", RegexOptions.IgnoreCase);
            }
            foreach (Match m in UnquotedDrivePathRe.Matches(remaining)) {
                if (!IsPathAllowed(m.Value, canonRoot)) {
                    reason = "path_outside_mount_root";
                    return "block_l3";
                }
            }
            reason = "safe_l2_in_scope";
            return "allow_l2";
        }

        // Protobuf field 4 (active_user_alias) decoder
        static bool ReadVarint(byte[] buf, ref int offset, out ulong value) {
            value = 0;
            int shift = 0;
            while (offset < buf.Length && shift < 64) {
                byte b = buf[offset++];
                value |= ((ulong)(b & 0x7F)) << shift;
                if ((b & 0x80) == 0) return true;
                shift += 7;
            }
            return false;
        }

        static string ResolveActiveUserAlias() {
            string envAlias = Environment.GetEnvironmentVariable("GEMINI_APP_RUN_USER_ALIAS");
            if (!string.IsNullOrWhiteSpace(envAlias)) return envAlias.Trim();

            string cfgPath = Environment.GetEnvironmentVariable("GEMINI_APP_RUN_ACCOUNT_CONFIG");
            if (string.IsNullOrWhiteSpace(cfgPath)) {
                string localApp = Environment.GetEnvironmentVariable("LOCALAPPDATA");
                if (string.IsNullOrWhiteSpace(localApp)) return null;
                cfgPath = Path.Combine(localApp, "Google", "Gemini", "Config", "account_config");
            }
            if (!File.Exists(cfgPath)) return null;
            try {
                byte[] buf = File.ReadAllBytes(cfgPath);
                int offset = 0;
                while (offset < buf.Length) {
                    ulong tag;
                    if (!ReadVarint(buf, ref offset, out tag)) return null;
                    ulong fieldNum = tag >> 3;
                    ulong wireType = tag & 0x07;
                    if (wireType == 0) {
                        ulong dummy;
                        if (!ReadVarint(buf, ref offset, out dummy)) return null;
                    } else if (wireType == 1) {
                        if (offset + 8 > buf.Length) return null;
                        offset += 8;
                    } else if (wireType == 2) {
                        ulong len;
                        if (!ReadVarint(buf, ref offset, out len)) return null;
                        if (len > (ulong)(buf.Length - offset)) return null;
                        if (fieldNum == 4) {
                            string alias = Encoding.UTF8.GetString(buf, offset, (int)len).Trim();
                            return string.IsNullOrEmpty(alias) ? null : alias;
                        }
                        offset += (int)len;
                    } else if (wireType == 5) {
                        if (offset + 4 > buf.Length) return null;
                        offset += 4;
                    } else {
                        return null;
                    }
                }
            } catch {
                return null;
            }
            return null;
        }

        static string GetConnectedFoldersFilePath() {
            string custom = Environment.GetEnvironmentVariable("GEMINI_APP_RUN_CONNECTED_FOLDERS_FILE");
            if (!string.IsNullOrWhiteSpace(custom)) return custom.Trim();
            string localApp = Environment.GetEnvironmentVariable("LOCALAPPDATA");
            if (!string.IsNullOrWhiteSpace(localApp)) {
                return Path.Combine(localApp, "geminidock", "connected_folders.json");
            }
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "share", "geminidock", "connected_folders.json");
        }

        static List<string> ReadConnectedFolders(string activeAlias) {
            var result = new List<string>();
            string envOverride = Environment.GetEnvironmentVariable("GEMINI_APP_RUN_CONNECTED_FOLDERS");
            if (!string.IsNullOrWhiteSpace(envOverride)) {
                string s = envOverride.Trim();
                if (s.StartsWith("[")) {
                    try {
                        object[] arr = Json.Deserialize<object[]>(s);
                        if (arr != null) {
                            foreach (object item in arr) AddUniqueAllowedRoot(result, Convert.ToString(item));
                        }
                    } catch {}
                } else {
                    foreach (string part in s.Split(';')) AddUniqueAllowedRoot(result, part);
                }
                return result;
            }

            string path = GetConnectedFoldersFilePath();
            if (!File.Exists(path)) return result;
            try {
                string text = File.ReadAllText(path, Encoding.UTF8);
                var dict = Json.Deserialize<Dictionary<string, object>>(text);
                if (dict == null) return result;
                string alias = string.IsNullOrWhiteSpace(activeAlias) ? "default" : activeAlias.Trim();
                object listObj = null;
                if (dict.ContainsKey("accounts") && dict["accounts"] is Dictionary<string, object>) {
                    var accts = (Dictionary<string, object>)dict["accounts"];
                    if (accts.ContainsKey(alias)) listObj = accts[alias];
                }
                if (listObj == null && dict.ContainsKey(alias)) listObj = dict[alias];
                if (listObj == null && dict.ContainsKey("folders")) listObj = dict["folders"];
                var col = listObj as System.Collections.IEnumerable;
                if (col != null && !(listObj is string)) {
                    foreach (object item in col) AddUniqueAllowedRoot(result, Convert.ToString(item));
                }
            } catch {}
            return result;
        }

        static void AddUniqueAllowedRoot(List<string> list, string raw) {
            if (string.IsNullOrWhiteSpace(raw)) return;
            string c = CanonicalPath(raw);
            if (!IsAllowedMountRoot(c)) return;
            foreach (string existing in list) {
                if (PathsEqual(existing, c)) return;
            }
            list.Add(c);
        }

        static void SaveConnectedFolder(string activeAlias, string folder) {
            string c = CanonicalPath(folder);
            string alias = string.IsNullOrWhiteSpace(activeAlias) ? "default" : activeAlias.Trim();
            string path = GetConnectedFoldersFilePath();
            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            Dictionary<string, object> data = new Dictionary<string, object>();
            if (File.Exists(path)) {
                try {
                    var existing = Json.Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8));
                    if (existing != null) data = existing;
                } catch {}
            }
            Dictionary<string, object> accounts;
            if (data.ContainsKey("accounts") && data["accounts"] is Dictionary<string, object>) {
                accounts = (Dictionary<string, object>)data["accounts"];
            } else {
                accounts = new Dictionary<string, object>();
                data["accounts"] = accounts;
            }
            var list = new List<string>();
            if (accounts.ContainsKey(alias)) {
                var col = accounts[alias] as System.Collections.IEnumerable;
                if (col != null && !(accounts[alias] is string)) {
                    foreach (object item in col) AddUniqueAllowedRoot(list, Convert.ToString(item));
                }
            }
            AddUniqueAllowedRoot(list, c);
            accounts[alias] = list;
            string tmp = path + "." + Process.GetCurrentProcess().Id + ".tmp";
            File.WriteAllText(tmp, Json.Serialize(data), new UTF8Encoding(false));
            if (File.Exists(path)) {
                File.Replace(tmp, path, null);
            } else {
                File.Move(tmp, path);
            }
        }

        static string FindBestConnectedRoot(string targetDir, List<string> roots) {
            string best = "";
            foreach (string r in roots) {
                if (!IsAllowedMountRoot(r)) continue;
                if (IsSubpath(targetDir, r)) {
                    string cr = CanonicalPath(r);
                    if (cr.Length > best.Length) best = cr;
                }
            }
            return best;
        }

        // Lock screen / screen saver diagnostics
        static bool IsScreenLocked(out string reason) {
            reason = "";
            try {
                bool saver = false;
                if (SystemParametersInfo(SPI_GETSCREENSAVERRUNNING, 0, ref saver, 0) && saver) {
                    reason = "screen_saver_running";
                    return true;
                }
            } catch {}
            try {
                IntPtr hDesk = OpenInputDesktop(0, false, DESKTOP_READOBJECTS);
                if (hDesk == IntPtr.Zero) {
                    reason = "input_desktop_unavailable";
                    return true;
                }
                try {
                    var sb = new StringBuilder(128);
                    int needed = 0;
                    if (GetUserObjectInformation(hDesk, UOI_NAME, sb, sb.Capacity * 2, out needed)) {
                        string name = sb.ToString();
                        if (!string.Equals(name, "Default", StringComparison.OrdinalIgnoreCase)) {
                            reason = "desktop_" + name;
                            return true;
                        }
                    }
                } finally {
                    CloseDesktop(hDesk);
                }
            } catch {}
            return false;
        }

        static string FindGeminiExe() {
            string localApp = Environment.GetEnvironmentVariable("LOCALAPPDATA");
            if (string.IsNullOrWhiteSpace(localApp)) return null;
            string baseDir = Path.Combine(localApp, "Google", "Gemini");
            if (!Directory.Exists(baseDir)) return null;
            Version bestVer = null;
            string bestExe = null;
            foreach (string dir in Directory.GetDirectories(baseDir, "app-*")) {
                string exe = Path.Combine(dir, "Gemini.exe");
                if (!File.Exists(exe)) continue;
                string verStr = Path.GetFileName(dir).Substring(4);
                Version v;
                if (!Version.TryParse(verStr, out v)) v = new Version(0, 0);
                if (bestVer == null || v > bestVer) {
                    bestVer = v;
                    bestExe = exe;
                }
            }
            if (bestExe != null) return bestExe;
            string fallback = Path.Combine(baseDir, "Gemini.exe");
            return File.Exists(fallback) ? fallback : null;
        }

        static HashSet<int> GetGeminiPids() {
            var pids = new HashSet<int>();
            foreach (var p in Process.GetProcessesByName("Gemini")) {
                pids.Add(p.Id);
            }
            return pids;
        }

        static bool LaunchGeminiDetached(string exePath, out string error) {
            error = "";
            if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath)) {
                error = "未找到 Gemini.exe";
                return false;
            }
            string cmdLine = "\"" + exePath + "\" --force-renderer-accessibility";
            var si = new STARTUPINFO();
            si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
            si.dwFlags = 1; // STARTF_USESHOWWINDOW
            si.wShowWindow = (short)SW_SHOWMINNOACTIVE;
            PROCESS_INFORMATION pi;
            uint flagsWithBreakaway = CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
            uint flagsFallback = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;

            bool ok = CreateProcessW(exePath, new StringBuilder(cmdLine), IntPtr.Zero, IntPtr.Zero, false, flagsWithBreakaway, IntPtr.Zero, Path.GetDirectoryName(exePath), ref si, out pi);
            if (!ok) {
                ok = CreateProcessW(exePath, new StringBuilder(cmdLine), IntPtr.Zero, IntPtr.Zero, false, flagsFallback, IntPtr.Zero, Path.GetDirectoryName(exePath), ref si, out pi);
            }
            if (!ok) {
                error = "CreateProcessW failed win32=" + Marshal.GetLastWin32Error();
                return false;
            }
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            return true;
        }

        static IntPtr FindGeminiMainWindow(out string winTitle) {
            winTitle = "";
            var pids = GetGeminiPids();
            if (pids.Count == 0) return IntPtr.Zero;
            IntPtr found = IntPtr.Zero;
            string foundTitle = "";
            EnumWindows(delegate(IntPtr hWnd, IntPtr lParam) {
                uint pid = 0;
                GetWindowThreadProcessId(hWnd, out pid);
                if (!pids.Contains((int)pid)) return true;
                if (!IsWindowVisible(hWnd)) return true;
                var sbCls = new StringBuilder(128);
                GetClassName(hWnd, sbCls, sbCls.Capacity);
                if (sbCls.ToString() != "Chrome_WidgetWin_1") return true;
                var sbTitle = new StringBuilder(256);
                GetWindowText(hWnd, sbTitle, sbTitle.Capacity);
                found = hWnd;
                foundTitle = sbTitle.ToString();
                return false;
            }, IntPtr.Zero);
            winTitle = foundTitle;
            return found;
        }

        static AutomationElement FindRootWebArea(AutomationElement windowEl) {
            if (windowEl == null) return null;
            try {
                var cond = new AndCondition(
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Document),
                    new PropertyCondition(AutomationElement.AutomationIdProperty, "RootWebArea")
                );
                // Prefer the one titled Google Gemini (main web app), fallback to any RootWebArea with children
                var docs = windowEl.FindAll(TreeScope.Descendants, cond);
                AutomationElement fallback = null;
                foreach (AutomationElement d in docs) {
                    string name = SafeName(d);
                    if (name.IndexOf("Gemini", StringComparison.OrdinalIgnoreCase) >= 0) {
                        return d;
                    }
                    if (fallback == null) fallback = d;
                }
                return fallback;
            } catch {
                return null;
            }
        }

        static string SafeName(AutomationElement el) {
            try { return el.Current.Name ?? ""; } catch { return ""; }
        }

        static string SafeClass(AutomationElement el) {
            try { return el.Current.ClassName ?? ""; } catch { return ""; }
        }

        static string SafeAid(AutomationElement el) {
            try { return el.Current.AutomationId ?? ""; } catch { return ""; }
        }

        static string SafeValue(AutomationElement el) {
            try {
                object p;
                if (el.TryGetCurrentPattern(ValuePattern.Pattern, out p)) {
                    return ((ValuePattern)p).Current.Value ?? "";
                }
            } catch {}
            return "";
        }

        static bool TrySetValue(AutomationElement el, string value) {
            try {
                object p;
                if (el.TryGetCurrentPattern(ValuePattern.Pattern, out p)) {
                    var vp = (ValuePattern)p;
                    if (!vp.Current.IsReadOnly) {
                        vp.SetValue(value);
                        return true;
                    }
                }
            } catch {}
            return false;
        }

        static bool TryInvoke(AutomationElement el) {
            try {
                object p;
                if (el.TryGetCurrentPattern(InvokePattern.Pattern, out p)) {
                    ((InvokePattern)p).Invoke();
                    return true;
                }
            } catch {}
            return false;
        }

        static bool TryToggleOn(AutomationElement el) {
            try {
                object p;
                if (el.TryGetCurrentPattern(TogglePattern.Pattern, out p)) {
                    var tp = (TogglePattern)p;
                    if (tp.Current.ToggleState != ToggleState.On) {
                        tp.Toggle();
                    }
                    return true;
                }
            } catch {}
            return TryInvoke(el);
        }

        static bool TryExpand(AutomationElement el) {
            try {
                object p;
                if (el.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out p)) {
                    ((ExpandCollapsePattern)p).Expand();
                    return true;
                }
            } catch {}
            return TryInvoke(el);
        }

        static AutomationElement FindFirstDescendant(AutomationElement root, int maxDepth, Predicate<AutomationElement> pred) {
            if (root == null) return null;
            var stack = new Stack<KeyValuePair<AutomationElement, int>>();
            stack.Push(new KeyValuePair<AutomationElement, int>(root, 0));
            var walker = TreeWalker.ControlViewWalker;
            int visited = 0;
            while (stack.Count > 0 && visited < 5000) {
                var cur = stack.Pop();
                visited++;
                if (pred(cur.Key)) return cur.Key;
                if (cur.Value >= maxDepth) continue;
                var children = new List<AutomationElement>();
                AutomationElement c = null;
                try { c = walker.GetFirstChild(cur.Key); } catch {}
                while (c != null) {
                    children.Add(c);
                    try { c = walker.GetNextSibling(c); } catch { break; }
                }
                for (int i = children.Count - 1; i >= 0; i--) {
                    stack.Push(new KeyValuePair<AutomationElement, int>(children[i], cur.Value + 1));
                }
            }
            return null;
        }

        static List<AutomationElement> FindAllDescendants(AutomationElement root, int maxDepth, int maxResults, Predicate<AutomationElement> pred) {
            var outList = new List<AutomationElement>();
            if (root == null) return outList;
            var stack = new Stack<KeyValuePair<AutomationElement, int>>();
            stack.Push(new KeyValuePair<AutomationElement, int>(root, 0));
            var walker = TreeWalker.ControlViewWalker;
            int visited = 0;
            while (stack.Count > 0 && visited < 6000 && outList.Count < maxResults) {
                var cur = stack.Pop();
                visited++;
                if (pred(cur.Key)) outList.Add(cur.Key);
                if (cur.Value >= maxDepth) continue;
                var children = new List<AutomationElement>();
                AutomationElement c = null;
                try { c = walker.GetFirstChild(cur.Key); } catch {}
                while (c != null) {
                    children.Add(c);
                    try { c = walker.GetNextSibling(c); } catch { break; }
                }
                for (int i = children.Count - 1; i >= 0; i--) {
                    stack.Push(new KeyValuePair<AutomationElement, int>(children[i], cur.Value + 1));
                }
            }
            return outList;
        }

        static bool IsNameMatch(string name, params string[] patterns) {
            if (string.IsNullOrEmpty(name)) return false;
            foreach (string pat in patterns) {
                if (name.IndexOf(pat, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            }
            return false;
        }

        static bool IsControlType(AutomationElement el, ControlType ct) {
            try { return el.Current.ControlType == ct; } catch { return false; }
        }

        static AutomationElement FindComposer(AutomationElement doc) {
            return FindFirstDescendant(doc, 24, delegate(AutomationElement el) {
                if (!IsControlType(el, ControlType.Edit)) return false;
                string name = SafeName(el);
                return IsNameMatch(name, "請輸入 Gemini 提示詞", "提示詞", "Enter a prompt", "Ask Gemini", "请输入");
            });
        }

        static AutomationElement FindSendButton(AutomationElement doc) {
            return FindFirstDescendant(doc, 24, delegate(AutomationElement el) {
                if (!IsControlType(el, ControlType.Button)) return false;
                string name = SafeName(el).Trim();
                return name == "傳送訊息" || name == "傳送" || name == "發送" || name == "提交"
                    || name == "Send message" || name == "Send" || name == "Submit"
                    || name == "发送消息" || name == "发送";
            });
        }

        static AutomationElement WaitForSendButton(IntPtr mainHwnd, AutomationElement fallbackDoc, int maxAttempts) {
            for (int i = 0; i < maxAttempts; i++) {
                AutomationElement freshDoc = FindRootWebArea(AutomationElement.FromHandle(mainHwnd)) ?? fallbackDoc;
                var btn = FindSendButton(freshDoc);
                if (btn != null) {
                    bool enabled = true;
                    try { enabled = btn.Current.IsEnabled; } catch {}
                    if (enabled) return btn;
                }
                Thread.Sleep(200);
            }
            return null;
        }

        static AutomationElement FindStopButton(AutomationElement doc) {
            return FindFirstDescendant(doc, 24, delegate(AutomationElement el) {
                if (!IsControlType(el, ControlType.Button)) return false;
                string name = SafeName(el).Trim();
                return IsNameMatch(name, "停止生成", "停止回應", "停止", "Stop response", "Stop");
            });
        }

        static AutomationElement FindFolderButton(AutomationElement doc) {
            return FindFirstDescendant(doc, 24, delegate(AutomationElement el) {
                if (!IsControlType(el, ControlType.Button)) return false;
                string name = SafeName(el).Trim();
                return name == "資料夾" || name == "Folder" || name == "文件夹";
            });
        }

        static bool SelectFolderListItem(IntPtr mainHwnd, AutomationElement fallbackDoc, string bestRoot, out string err) {
            err = "";
            AutomationElement doc = FindRootWebArea(AutomationElement.FromHandle(mainHwnd)) ?? fallbackDoc;
            var folderBtn = FindFolderButton(doc);
            if (folderBtn == null) {
                err = "找不到任務模式「資料夾」按鈕";
                return false;
            }
            object expObj;
            if (!folderBtn.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out expObj)) {
                err = "「資料夾」按鈕不支援 ExpandCollapsePattern";
                return false;
            }
            var ec = (ExpandCollapsePattern)expObj;
            ec.Expand();
            string normTarget = CanonicalPath(bestRoot);
            AutomationElement matched = null;
            var itemCond = new OrCondition(
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.ListItem),
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.MenuItem)
            );
            for (int attempt = 0; attempt < 10 && matched == null; attempt++) {
                Thread.Sleep(250);
                AutomationElement freshDoc = FindRootWebArea(AutomationElement.FromHandle(mainHwnd)) ?? doc;
                AutomationElementCollection items;
                try {
                    items = freshDoc.FindAll(TreeScope.Descendants, itemCond);
                } catch {
                    continue;
                }
                foreach (AutomationElement it in items) {
                    string n = Regex.Replace(SafeName(it).Replace('\u00a0', ' ').Replace('\r', ' ').Replace('\n', ' '), @"\s+", " ").Trim();
                    if (string.IsNullOrEmpty(n)) continue;
                    // Match exact trailing path (e.g. "My Projects D:\My Projects") so sibling prefixes never collide
                    if (n.EndsWith(normTarget, StringComparison.OrdinalIgnoreCase)) {
                        int startIdx = n.Length - normTarget.Length;
                        if (startIdx == 0 || char.IsWhiteSpace(n[startIdx - 1])) {
                            matched = it;
                            break;
                        }
                    }
                }
            }
            if (matched == null) {
                try { ec.Collapse(); } catch {}
                err = "「資料夾」選單中未找到已授權目錄：" + normTarget;
                return false;
            }
            bool clicked = TryInvoke(matched);
            if (!clicked) {
                object selObj;
                if (matched.TryGetCurrentPattern(SelectionItemPattern.Pattern, out selObj)) {
                    try { ((SelectionItemPattern)selObj).Select(); clicked = true; } catch {}
                }
            }
            Thread.Sleep(300);
            try { ec.Collapse(); } catch {}
            if (!clicked) {
                err = "無法點選資料夾項目：" + normTarget;
                return false;
            }
            return true;
        }

        static AutomationElement FindTaskModeToggle(AutomationElement doc) {
            return FindFirstDescendant(doc, 22, delegate(AutomationElement el) {
                if (!IsControlType(el, ControlType.Button)) return false;
                string name = SafeName(el).Trim();
                return name == "任務" || name == "Task" || name == "Tasks" || name == "任务";
            });
        }

        static AutomationElement FindNewChatLink(AutomationElement doc) {
            return FindFirstDescendant(doc, 20, delegate(AutomationElement el) {
                if (!IsControlType(el, ControlType.Hyperlink) && !IsControlType(el, ControlType.Button)) return false;
                string name = SafeName(el).Trim();
                return name == "新對話" || name == "New chat" || name == "新对话" || SafeClass(el).Contains("side-nav-sparkle-button");
            });
        }

        static AutomationElement FindModelPicker(AutomationElement doc) {
            return FindFirstDescendant(doc, 22, delegate(AutomationElement el) {
                if (!IsControlType(el, ControlType.Button)) return false;
                string name = SafeName(el);
                return IsNameMatch(name, "開啟模式挑選器", "模式挑選器", "Open mode picker", "模式选择");
            });
        }

        static string ExtractModelTier(AutomationElement picker) {
            if (picker == null) return "";
            string name = SafeName(picker);
            Match mz = ModelTierZhRe.Match(name);
            if (mz.Success) return mz.Groups[1].Value.Trim();
            Match me = ModelTierEnRe.Match(name);
            if (me.Success) return me.Groups[1].Value.Trim();
            return "";
        }

        static AutomationElement FindSidebarRecentGroup(AutomationElement doc) {
            return FindFirstDescendant(doc, 16, delegate(AutomationElement el) {
                if (!IsControlType(el, ControlType.Group)) return false;
                string name = SafeName(el).Trim();
                return name == "近期對話" || name == "Recent" || name == "近期对话";
            });
        }

        static string ExtractConvIdFromElement(AutomationElement el) {
            string val = SafeValue(el);
            Match m = ConvIdRe.Match(val);
            if (m.Success) return m.Groups[1].Value;
            return "";
        }

        static AutomationElement FindSidebarConvLink(AutomationElement doc, string convId) {
            if (string.IsNullOrWhiteSpace(convId)) return null;
            AutomationElement sidebar = FindSidebarRecentGroup(doc);
            if (sidebar == null) return null;
            return FindFirstDescendant(sidebar, 10, delegate(AutomationElement el) {
                if (!IsControlType(el, ControlType.Hyperlink)) return false;
                string val = SafeValue(el);
                return !string.IsNullOrEmpty(val) && val.IndexOf(convId, StringComparison.OrdinalIgnoreCase) >= 0;
            });
        }

        static string GetCurrentConvId(AutomationElement doc) {
            string val = SafeValue(doc);
            Match m = ConvIdRe.Match(val);
            return m.Success ? m.Groups[1].Value : "";
        }

        static bool IsAutomationTitle(string title) {
            if (string.IsNullOrEmpty(title)) return false;
            return title.StartsWith("pool-", StringComparison.OrdinalIgnoreCase)
                || title.StartsWith("[GD-", StringComparison.OrdinalIgnoreCase)
                || title.StartsWith("gd-", StringComparison.OrdinalIgnoreCase);
        }

        static bool SwitchModelIfNeeded(AutomationElement doc, string targetModel, out string currentModel, out bool changed, out List<string> available) {
            currentModel = "";
            changed = false;
            available = new List<string>();
            AutomationElement picker = FindModelPicker(doc);
            if (picker == null) return false;
            currentModel = ExtractModelTier(picker);
            if (string.IsNullOrWhiteSpace(targetModel)) return true;
            if (string.Equals(currentModel, targetModel.Trim(), StringComparison.OrdinalIgnoreCase)) {
                return true;
            }
            if (!TryExpand(picker)) return false;
            Thread.Sleep(250);
            var items = FindAllDescendants(doc, 28, 30, delegate(AutomationElement el) {
                return IsControlType(el, ControlType.MenuItem) || IsControlType(el, ControlType.ListItem) || IsControlType(el, ControlType.RadioButton);
            });
            AutomationElement matchItem = null;
            foreach (var it in items) {
                string n = SafeName(it).Trim();
                if (!string.IsNullOrEmpty(n)) available.Add(n);
                if (n.IndexOf(targetModel.Trim(), StringComparison.OrdinalIgnoreCase) >= 0 && matchItem == null) {
                    matchItem = it;
                }
            }
            if (matchItem == null) {
                return false;
            }
            if (TryInvoke(matchItem)) {
                Thread.Sleep(250);
                currentModel = ExtractModelTier(FindModelPicker(doc));
                changed = true;
                return true;
            }
            return false;
        }

        static bool IsInsideElement(AutomationElement el, AutomationElement ancestor) {
            if (el == null || ancestor == null) return false;
            var walker = TreeWalker.ControlViewWalker;
            AutomationElement cur = el;
            int depth = 0;
            while (cur != null && depth < 25) {
                if (Automation.Compare(cur, ancestor)) return true;
                try { cur = walker.GetParent(cur); } catch { return false; }
                depth++;
            }
            return false;
        }

        static string CollectSurroundingCardText(AutomationElement btn, out bool truncated) {
            truncated = false;
            var walker = TreeWalker.ControlViewWalker;
            AutomationElement container = btn;
            string bestText = "";
            for (int i = 0; i < 6; i++) {
                AutomationElement p = null;
                try { p = walker.GetParent(container); } catch { break; }
                if (p == null || IsControlType(p, ControlType.Document)) break;
                container = p;
                var sb = new StringBuilder();
                var nodes = FindAllDescendants(container, 10, 200, delegate(AutomationElement el) {
                    return IsControlType(el, ControlType.Text) || IsControlType(el, ControlType.Edit) || IsControlType(el, ControlType.Button);
                });
                foreach (var n in nodes) {
                    string txt = SafeName(n).Trim();
                    if (!string.IsNullOrEmpty(txt)) {
                        sb.AppendLine(txt);
                        if (sb.Length > MaxCardTextLen) {
                            truncated = true;
                            return sb.ToString();
                        }
                    }
                }
                string candidate = sb.ToString().Trim();
                if (candidate.Length > bestText.Length) bestText = candidate;
                if (candidate.Length >= 20 && CardContextHintRe.IsMatch(candidate)) {
                    return candidate;
                }
            }
            return bestText;
        }

        static AutomationElement FindMainWindowDoc(out IntPtr hwnd, out string title, out string errMsg, out int errCode) {
            hwnd = IntPtr.Zero;
            title = "";
            errMsg = "";
            errCode = 0;
            var pids = GetGeminiPids();
            if (pids.Count == 0) {
                errCode = 11;
                errMsg = "Gemini.exe 未執行";
                return null;
            }
            hwnd = FindGeminiMainWindow(out title);
            if (hwnd == IntPtr.Zero) {
                errCode = 11;
                errMsg = "找不到可見的 Gemini.exe 主視窗";
                return null;
            }
            var winEl = AutomationElement.FromHandle(hwnd);
            var doc = FindRootWebArea(winEl);
            if (doc == null) {
                errCode = 10;
                errMsg = "Gemini.exe 已啟動但未啟用無障礙樹（缺少 --force-renderer-accessibility）；請用 GeminiDock 捷徑啟動或關閉後重試";
                return null;
            }
            return doc;
        }

        static void Main(string[] args) {
            Console.OutputEncoding = new UTF8Encoding(false);
            if (args.Length == 0) {
                EmitAndExit(ErrorResult(2, "用法: gemini-win-helper <check|dump|resolve-mount|plan-desktop-restore|composer-ready|connect-folder|prepare-pool-slot|dismiss-backup-prompt|dispatch|conv-status|continue-conv|stop-conv|click-stop|rename-conv|read-model|launch-app|close-app>"));
            }

            SetThreadExecutionState(ES_SYSTEM_REQUIRED);
            string cmd = args[0];

            if (cmd == "classify-card") {
                Console.InputEncoding = new UTF8Encoding(false);
                string mountDir = GetArg(args, "--mount-dir", "");
                string cardText = Console.In.ReadToEnd();
                string reason;
                string verdict = ClassifyConfirmationCard(cardText, mountDir, out reason);
                var res = MakeResult(true, 0);
                res["verdict"] = verdict;
                res["reason"] = reason;
                EmitAndExit(res);
            }

            if (cmd == "launch-app") {
                if (GetGeminiPids().Count > 0) {
                    var okRes = MakeResult(true, 0);
                    okRes["gemini_running"] = true;
                    okRes["message"] = "Gemini.exe 已在執行中";
                    EmitAndExit(okRes);
                }
                string exe = FindGeminiExe();
                string err;
                if (!LaunchGeminiDetached(exe, out err)) {
                    EmitAndExit(ErrorResult(11, err));
                }
                var res = MakeResult(true, 0);
                res["gemini_running"] = true;
                res["message"] = "已於背景啟動 Gemini.exe --force-renderer-accessibility";
                EmitAndExit(res);
            }

            if (cmd == "close-app") {
                string wt;
                IntPtr h = FindGeminiMainWindow(out wt);
                if (h != IntPtr.Zero) {
                    PostMessage(h, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                }
                var res = MakeResult(true, 0);
                res["message"] = h != IntPtr.Zero ? "已發送 WM_CLOSE" : "無運行中視窗";
                EmitAndExit(res);
            }

            if (cmd == "resolve-mount") {
                string dir = GetArg(args, "--dir", "");
                if (string.IsNullOrWhiteSpace(dir)) {
                    EmitAndExit(ErrorResult(2, "resolve-mount 需要 --dir 參數"));
                }
                string alias = ResolveActiveUserAlias();
                var connected = ReadConnectedFolders(alias);
                string target = CanonicalPath(dir);
                string best = FindBestConnectedRoot(target, connected);
                string mode = string.IsNullOrEmpty(best) ? "unconnected" : (PathsEqual(best, target) ? "exact" : "parent");
                var res = MakeResult(true, 0);
                res["folder_mode"] = mode;
                res["mount_dir"] = best;
                res["target_dir"] = target;
                res["connected_folders"] = connected;
                res["active_user_alias"] = alias ?? "";
                EmitAndExit(res);
            }

            if (cmd == "plan-desktop-restore") {
                var res = MakeResult(true, 0);
                res["desktop_restored"] = true;
                res["gemini_prev_state"] = "background";
                res["restore_steps"] = new string[0];
                res["restore_sec"] = 0.0;
                EmitAndExit(res);
            }

            if (cmd == "dismiss-backup-prompt") {
                var res = MakeResult(true, 0);
                res["backup_skipped"] = false;
                EmitAndExit(res);
            }

            if (cmd == "connect-folder") {
                string dir = GetArg(args, "--dir", "");
                if (string.IsNullOrWhiteSpace(dir)) {
                    EmitAndExit(ErrorResult(2, "connect-folder 需要 --dir 參數"));
                }
                string target = CanonicalPath(dir);
                if (!IsAllowedMountRoot(target)) {
                    EmitAndExit(ErrorResult(13, "禁止掛載磁碟根目錄、使用者主目錄或系統目錄：" + target));
                }
                string alias = ResolveActiveUserAlias();
                SaveConnectedFolder(alias, target);
                var res = MakeResult(true, 0);
                res["mount_dir"] = target;
                res["target_dir"] = target;
                res["active_user_alias"] = alias ?? "";
                res["connected_folders"] = ReadConnectedFolders(alias);
                res["message"] = "已登記至 Windows connected_folders.json；請確認 Gemini 設定 → 任務 → 連結的資料夾已授權此目錄";
                EmitAndExit(res);
            }

            if (cmd == "check") {
                string lockReason;
                bool screenLocked = IsScreenLocked(out lockReason);
                string exe = FindGeminiExe();
                bool installed = !string.IsNullOrEmpty(exe);
                bool running = GetGeminiPids().Count > 0;
                string alias = ResolveActiveUserAlias();
                var connected = ReadConnectedFolders(alias);
                var res = MakeResult(true, 0);
                res["gemini_installed"] = installed;
                res["gemini_running"] = running;
                res["active_user_alias"] = alias ?? "";
                res["connected_folders"] = connected;
                res["screen_locked"] = screenLocked;
                res["display_asleep"] = false;
                res["password_required"] = screenLocked;
                res["screen_saver_running"] = (lockReason == "screen_saver_running");
                if (screenLocked) res["window_unavailable_reason"] = lockReason;

                if (!installed) {
                    res["ok"] = false;
                    res["code"] = 11;
                    res["trusted"] = false;
                    res["error"] = "未安裝 Windows Gemini 桌面版";
                    EmitAndExit(res);
                }
                if (!running) {
                    res["ok"] = false;
                    res["code"] = 11;
                    res["trusted"] = false;
                    res["error"] = "Gemini.exe 未執行";
                    EmitAndExit(res);
                }
                IntPtr hwnd;
                string wt, emsg;
                int ecode;
                var doc = FindMainWindowDoc(out hwnd, out wt, out emsg, out ecode);
                if (doc == null) {
                    res["ok"] = false;
                    res["code"] = ecode;
                    res["trusted"] = false;
                    res["error"] = emsg;
                    EmitAndExit(res);
                }
                res["trusted"] = true;
                res["window_title"] = wt;
                res["composer_ready"] = (FindComposer(doc) != null);
                res["model_tier"] = ExtractModelTier(FindModelPicker(doc));
                EmitAndExit(res);
            }

            // All remaining subcommands need live Gemini.exe RootWebArea
            IntPtr mainHwnd;
            string winTitle, docErr;
            int docCode;
            AutomationElement webDoc = FindMainWindowDoc(out mainHwnd, out winTitle, out docErr, out docCode);
            if (webDoc == null) {
                string lr;
                bool sl = IsScreenLocked(out lr);
                var err = ErrorResult(docCode, docErr);
                err["screen_locked"] = sl;
                err["window_unavailable_reason"] = string.IsNullOrEmpty(lr) ? "root_web_area_unavailable" : lr;
                EmitAndExit(err);
            }

            if (cmd == "dump") {
                var res = MakeResult(true, 0);
                res["window_title"] = winTitle;
                res["composer_ready"] = (FindComposer(webDoc) != null);
                res["has_stop_button"] = (FindStopButton(webDoc) != null);
                res["model_tier"] = ExtractModelTier(FindModelPicker(webDoc));
                res["conv_id"] = GetCurrentConvId(webDoc);
                var sidebar = FindSidebarRecentGroup(webDoc);
                int convCount = 0;
                var poolTitles = new List<string>();
                if (sidebar != null) {
                    var links = FindAllDescendants(sidebar, 8, 60, delegate(AutomationElement el) {
                        return IsControlType(el, ControlType.Hyperlink);
                    });
                    convCount = links.Count;
                    foreach (var l in links) {
                        string n = SafeName(l).Trim();
                        if (IsAutomationTitle(n)) poolTitles.Add(n);
                    }
                }
                res["message"] = string.Format("sidebar_convs={0}, pool_titles={1}", convCount, poolTitles.Count);
                EmitAndExit(res);
            }

            if (cmd == "composer-ready") {
                bool includeText = HasFlag(args, "--include-draft-text");
                var comp = FindComposer(webDoc);
                string draft = comp != null ? SafeValue(comp) : "";
                bool hasDraft = !IsComposerEmptyOrPlaceholder(draft);
                var res = MakeResult(comp != null, comp != null ? 0 : 12);
                res["composer_ready"] = (comp != null);
                res["composer_has_draft"] = hasDraft;
                res["composer_draft_len"] = hasDraft ? draft.Length : 0;
                if (includeText && hasDraft) res["composer_draft_text"] = draft;
                EmitAndExit(res);
            }

            if (cmd == "read-model") {
                var picker = FindModelPicker(webDoc);
                string tier = ExtractModelTier(picker);
                var res = MakeResult(picker != null, picker != null ? 0 : 12);
                res["model_tier"] = tier;
                res["model_readable"] = !string.IsNullOrEmpty(tier);
                EmitAndExit(res);
            }

            if (cmd == "stop-conv" || cmd == "click-stop") {
                string convId = GetArg(args, "--conv-id", "");
                if (!string.IsNullOrWhiteSpace(convId)) {
                    var row = FindSidebarConvLink(webDoc, convId);
                    if (row != null) {
                        TryInvoke(row);
                        Thread.Sleep(250);
                    }
                }
                var stopBtn = FindStopButton(webDoc);
                bool stopped = false;
                if (stopBtn != null) {
                    stopped = TryInvoke(stopBtn);
                }
                var res = MakeResult(true, 0);
                res["stopped"] = stopped;
                res["has_stop_button"] = (stopBtn != null);
                EmitAndExit(res);
            }

            if (cmd == "conv-status") {
                string convId = GetArg(args, "--conv-id", "");
                string mountDir = GetArg(args, "--mount-dir", "");
                bool allowTool = HasFlag(args, "--allow-tool-confirmation");
                if (string.IsNullOrWhiteSpace(convId)) {
                    EmitAndExit(ErrorResult(2, "conv-status 需要 --conv-id 參數"));
                }
                var row = FindSidebarConvLink(webDoc, convId);
                string curId = GetCurrentConvId(webDoc);
                bool onTarget = !string.IsNullOrEmpty(curId) && string.Equals(curId, convId, StringComparison.OrdinalIgnoreCase);
                if (!onTarget && row != null) {
                    TryInvoke(row);
                    Thread.Sleep(300);
                    curId = GetCurrentConvId(webDoc);
                    onTarget = string.Equals(curId, convId, StringComparison.OrdinalIgnoreCase);
                }
                bool convFound = (row != null) || onTarget;
                bool hasStop = (FindStopButton(webDoc) != null);
                bool needsAttention = false;
                string toolAllowed = "";
                string cardTextOut = "";
                string msg = "";

                if (convFound) {
                    var sidebar = FindSidebarRecentGroup(webDoc);
                    var allowBtns = FindAllDescendants(webDoc, 26, 20, delegate(AutomationElement el) {
                        if (!IsControlType(el, ControlType.Button)) return false;
                        string n = SafeName(el).Trim();
                        bool isAllow = (n == "允許" || n == "執行" || n == "Allow" || n == "Run" || n == "Approve" || n == "要執行" || n == "运行");
                        if (!isAllow) return false;
                        bool isEnabled = false;
                        try { isEnabled = el.Current.IsEnabled; } catch {}
                        if (!isEnabled) return false;
                        return sidebar == null || !IsInsideElement(el, sidebar);
                    });
                    if (allowBtns.Count > 0) {
                        var btn = allowBtns[0];
                        bool truncated = false;
                        string cardText = CollectSurroundingCardText(btn, out truncated);
                        if (allowTool) {
                            string reason;
                            string verdict;
                            if (truncated) {
                                verdict = "block_l3";
                                reason = "card_text_too_long";
                            } else if (string.IsNullOrWhiteSpace(cardText) || !CardContextHintRe.IsMatch(cardText) || cardText.Length < 12) {
                                verdict = "block_l3";
                                reason = "insufficient_card_context";
                            } else {
                                verdict = ClassifyConfirmationCard(cardText, mountDir, out reason);
                            }
                            if (verdict == "allow_l2") {
                                if (TryInvoke(btn)) {
                                    toolAllowed = "clicked";
                                    msg = "L2 safe tool confirmation approved";
                                } else {
                                    needsAttention = true;
                                    msg = "failed_to_invoke_allow_button";
                                }
                            } else {
                                needsAttention = true;
                                toolAllowed = "blocked_l3";
                                msg = "L3 blocked: " + reason;
                            }
                        } else {
                            needsAttention = true;
                        }
                        if (!string.IsNullOrEmpty(cardText) && !truncated) {
                            cardTextOut = cardText;
                        }
                    }
                }

                var res = MakeResult(true, 0);
                res["conv_found"] = convFound;
                res["in_progress"] = hasStop;
                res["has_stop_button"] = hasStop;
                res["needs_attention"] = needsAttention;
                res["sidebar_busy"] = hasStop;
                if (!string.IsNullOrEmpty(toolAllowed)) res["tool_allowed"] = toolAllowed;
                if (!string.IsNullOrEmpty(cardTextOut)) res["tool_card_text"] = cardTextOut;
                if (!string.IsNullOrEmpty(msg)) res["message"] = msg;
                EmitAndExit(res);
            }

            if (cmd == "rename-conv") {
                string convId = GetArg(args, "--conv-id", "");
                string title = GetArg(args, "--title", "");
                if (string.IsNullOrWhiteSpace(convId) || string.IsNullOrWhiteSpace(title)) {
                    EmitAndExit(ErrorResult(2, "rename-conv 需要 --conv-id 與 --title 參數"));
                }
                var row = FindSidebarConvLink(webDoc, convId);
                if (row == null) {
                    var resNF = MakeResult(false, 12);
                    resNF["renamed"] = false;
                    resNF["error"] = "找不到目標會話：" + convId;
                    EmitAndExit(resNF);
                }
                var walker = TreeWalker.ControlViewWalker;
                AutomationElement parent = null;
                try { parent = walker.GetParent(row); } catch {}
                AutomationElement moreBtn = null;
                if (parent != null) {
                    moreBtn = FindFirstDescendant(parent, 3, delegate(AutomationElement el) {
                        return IsControlType(el, ControlType.Button) && IsNameMatch(SafeName(el), "更多動作選項", "More options", "更多");
                    });
                }
                bool renamed = false;
                if (moreBtn != null && TryExpand(moreBtn)) {
                    Thread.Sleep(200);
                    var renameItem = FindFirstDescendant(webDoc, 28, delegate(AutomationElement el) {
                        return (IsControlType(el, ControlType.MenuItem) || IsControlType(el, ControlType.Button))
                            && IsNameMatch(SafeName(el), "重新命名", "Rename", "重命名");
                    });
                    if (renameItem != null && TryInvoke(renameItem)) {
                        Thread.Sleep(200);
                        var editBox = FindFirstDescendant(webDoc, 28, delegate(AutomationElement el) {
                            return IsControlType(el, ControlType.Edit) && el != FindComposer(webDoc);
                        });
                        if (editBox != null && TrySetValue(editBox, title)) {
                            var confirmBtn = FindFirstDescendant(webDoc, 28, delegate(AutomationElement el) {
                                return IsControlType(el, ControlType.Button) && IsNameMatch(SafeName(el), "重新命名", "儲存", "確定", "Rename", "Save");
                            });
                            if (confirmBtn != null && TryInvoke(confirmBtn)) renamed = true;
                        }
                    }
                }
                var res = MakeResult(renamed, renamed ? 0 : 12);
                res["renamed"] = renamed;
                res["conv_title"] = title;
                EmitAndExit(res);
            }

            if (cmd == "prepare-pool-slot") {
                string targetDir = GetArg(args, "--dir", "");
                if (string.IsNullOrWhiteSpace(targetDir)) {
                    EmitAndExit(ErrorResult(2, "prepare-pool-slot 需要 --dir 參數"));
                }
                string absDir = CanonicalPath(targetDir);
                string alias = ResolveActiveUserAlias();
                var connected = ReadConnectedFolders(alias);
                string bestRoot = FindBestConnectedRoot(absDir, connected);
                if (string.IsNullOrEmpty(bestRoot)) {
                    var uErr = ErrorResult(13, "目錄 " + absDir + " 未在已連接目錄中，請先執行 connect-folder 登記並於 Gemini 設定授權。");
                    uErr["folder_mode"] = "unconnected";
                    uErr["target_dir"] = absDir;
                    EmitAndExit(uErr);
                }

                var beforeIds = new HashSet<string>(ListSidebarConvIds(webDoc), StringComparer.OrdinalIgnoreCase);
                string curUrlId = GetCurrentConvId(webDoc);
                if (!string.IsNullOrEmpty(curUrlId)) {
                    var newChat = FindNewChatLink(webDoc);
                    if (newChat != null) {
                        TryInvoke(newChat);
                        Thread.Sleep(500);
                    }
                }
                var taskToggle = FindTaskModeToggle(webDoc);
                if (taskToggle != null) {
                    TryToggleOn(taskToggle);
                    Thread.Sleep(400);
                }
                if (FindFolderButton(webDoc) != null) {
                    string folderErr;
                    if (!SelectFolderListItem(mainHwnd, webDoc, bestRoot, out folderErr)) {
                        var fErr = ErrorResult(13, folderErr);
                        fErr["target_dir"] = absDir;
                        fErr["mount_dir"] = bestRoot;
                        EmitAndExit(fErr);
                    }
                    Thread.Sleep(350);
                    webDoc = FindRootWebArea(AutomationElement.FromHandle(mainHwnd)) ?? webDoc;
                }
                var comp = FindComposer(webDoc);
                if (comp == null) {
                    EmitAndExit(ErrorResult(12, "找不到提示詞輸入框"));
                }
                string initPrompt = "[gapp-pool] 初始化後台複用會話槽位（mount=" + bestRoot + "），請只回覆 OK，不要修改任何檔案。";
                if (!TrySetValue(comp, initPrompt)) {
                    EmitAndExit(ErrorResult(14, "初始化槽位寫入提示詞失敗"));
                }
                var sendBtn = WaitForSendButton(mainHwnd, webDoc, 12);
                if (sendBtn == null || !TryInvoke(sendBtn)) {
                    EmitAndExit(ErrorResult(14, "初始化槽位找不到或無法點擊傳送按鈕"));
                }
                string newConvId = "";
                for (int i = 0; i < 80; i++) {
                    Thread.Sleep(250);
                    AutomationElement freshDoc = FindRootWebArea(AutomationElement.FromHandle(mainHwnd)) ?? webDoc;
                    string fromUrl = GetCurrentConvId(freshDoc);
                    if (!string.IsNullOrEmpty(fromUrl) && !beforeIds.Contains(fromUrl)) {
                        newConvId = fromUrl;
                        break;
                    }
                    foreach (string id in ListSidebarConvIds(freshDoc)) {
                        if (!beforeIds.Contains(id)) {
                            newConvId = id;
                            break;
                        }
                    }
                    if (!string.IsNullOrEmpty(newConvId)) break;
                }
                bool slotIdleReady = false;
                if (!string.IsNullOrEmpty(newConvId)) {
                    double idleWaitSec = 25.0;
                    string envWait = Environment.GetEnvironmentVariable("GEMINI_APP_RUN_PREPARE_IDLE_WAIT_SEC");
                    double parsedWait;
                    if (!string.IsNullOrWhiteSpace(envWait) && double.TryParse(envWait.Trim(), out parsedWait) && parsedWait >= 0.0) {
                        idleWaitSec = parsedWait;
                    }
                    Thread.Sleep(600);
                    DateTime deadline = DateTime.UtcNow.AddSeconds(idleWaitSec);
                    while (DateTime.UtcNow < deadline) {
                        AutomationElement freshDoc = FindRootWebArea(AutomationElement.FromHandle(mainHwnd)) ?? webDoc;
                        if (FindStopButton(freshDoc) == null) {
                            slotIdleReady = true;
                            break;
                        }
                        Thread.Sleep(350);
                    }
                }
                var res = MakeResult(true, 0);
                res["conv_id"] = newConvId;
                res["mount_dir"] = bestRoot;
                res["target_dir"] = absDir;
                res["folder_mode"] = PathsEqual(bestRoot, absDir) ? "exact" : "parent";
                res["composer_ready"] = true;
                res["slot_idle_ready"] = slotIdleReady;
                res["message"] = slotIdleReady ? ("已預建掛載 " + bestRoot + " 的空閒複用會話槽位") : ("已預建會話槽位（仍在等待初始化回覆）");
                EmitAndExit(res);
            }

            if (cmd == "dispatch" || cmd == "continue-conv") {
                string prompt = GetArg(args, "--prompt", "");
                string convId = GetArg(args, "--conv-id", "");
                string mountDir = GetArg(args, "--mount-dir", "");
                string model = GetArg(args, "--model", "");
                bool allowNew = HasFlag(args, "--allow-folder-menu");
                var preferred = GetAllArgValues(args, "--preferred-conv");
                var excluded = new HashSet<string>(GetAllArgValues(args, "--exclude-conv"), StringComparer.OrdinalIgnoreCase);

                if (string.IsNullOrWhiteSpace(prompt)) {
                    EmitAndExit(ErrorResult(2, cmd + " 需要 --prompt 參數"));
                }
                if (cmd == "continue-conv" && string.IsNullOrWhiteSpace(convId)) {
                    EmitAndExit(ErrorResult(2, "continue-conv 需要 --conv-id 參數"));
                }

                bool openingNew = false;
                string selectedConvId = convId;
                if (cmd == "dispatch" && string.IsNullOrWhiteSpace(selectedConvId)) {
                    foreach (string cand in preferred) {
                        if (excluded.Contains(cand)) continue;
                        var link = FindSidebarConvLink(webDoc, cand);
                        if (link != null) {
                            selectedConvId = cand;
                            break;
                        }
                    }
                    if (string.IsNullOrWhiteSpace(selectedConvId)) {
                        if (allowNew) {
                            openingNew = true;
                        } else {
                            var noSlot = ErrorResult(13, "無可用空閒複用會話槽位（可先跑 prepare-pool 或加 --allow-folder-menu）");
                            noSlot["pool_all_busy"] = true;
                            EmitAndExit(noSlot);
                        }
                    }
                }

                var beforeIds = new HashSet<string>(ListSidebarConvIds(webDoc), StringComparer.OrdinalIgnoreCase);
                if (openingNew) {
                    string curUrlId = GetCurrentConvId(webDoc);
                    if (!string.IsNullOrEmpty(curUrlId)) {
                        var newChat = FindNewChatLink(webDoc);
                        if (newChat != null) {
                            TryInvoke(newChat);
                            Thread.Sleep(500);
                        }
                    }
                    var taskToggle = FindTaskModeToggle(webDoc);
                    if (taskToggle != null) {
                        TryToggleOn(taskToggle);
                        Thread.Sleep(400);
                    }
                    if (!string.IsNullOrWhiteSpace(mountDir) && FindFolderButton(webDoc) != null) {
                        string folderErr;
                        if (!SelectFolderListItem(mainHwnd, webDoc, CanonicalPath(mountDir), out folderErr)) {
                            EmitAndExit(ErrorResult(13, folderErr));
                        }
                        Thread.Sleep(350);
                        webDoc = FindRootWebArea(AutomationElement.FromHandle(mainHwnd)) ?? webDoc;
                    }
                } else if (!string.IsNullOrWhiteSpace(selectedConvId)) {
                    string curUrlId = GetCurrentConvId(webDoc);
                    if (!string.Equals(curUrlId, selectedConvId, StringComparison.OrdinalIgnoreCase)) {
                        var row = FindSidebarConvLink(webDoc, selectedConvId);
                        if (row != null) {
                            TryInvoke(row);
                            Thread.Sleep(500);
                        }
                    }
                }

                if (FindStopButton(webDoc) != null) {
                    var busyRes = ErrorResult(13, "目標會話仍在執行中");
                    busyRes["pool_all_busy"] = true;
                    EmitAndExit(busyRes);
                }
                string curModel = "";
                bool modelChanged = false;
                var availModels = new List<string>();
                if (!string.IsNullOrWhiteSpace(model)) {
                    if (!SwitchModelIfNeeded(webDoc, model, out curModel, out modelChanged, out availModels)) {
                        var mErr = ErrorResult(12, "無法切換至模型：" + model);
                        mErr["model_tier"] = curModel;
                        mErr["available_models"] = availModels;
                        EmitAndExit(mErr);
                    }
                } else {
                    curModel = ExtractModelTier(FindModelPicker(webDoc));
                }
                var comp = FindComposer(webDoc);
                if (comp == null) {
                    EmitAndExit(ErrorResult(14, "找不到提示詞輸入框"));
                }
                if (!TrySetValue(comp, prompt)) {
                    EmitAndExit(ErrorResult(14, "無法寫入提示詞（ValuePattern.SetValue 失敗）"));
                }
                var sendBtn = WaitForSendButton(mainHwnd, webDoc, 12);
                if (sendBtn == null) {
                    EmitAndExit(ErrorResult(14, "找不到傳送按鈕"));
                }
                if (!TryInvoke(sendBtn)) {
                    EmitAndExit(ErrorResult(14, "觸發傳送按鈕失敗"));
                }
                bool cleared = false;
                string promptTrim = prompt.Trim();
                for (int i = 0; i < 20; i++) {
                    Thread.Sleep(200);
                    AutomationElement freshDoc = FindRootWebArea(AutomationElement.FromHandle(mainHwnd)) ?? webDoc;
                    if (FindStopButton(freshDoc) != null) {
                        cleared = true;
                        break;
                    }
                    var cNow = FindComposer(freshDoc);
                    if (cNow == null) {
                        cleared = true;
                        break;
                    }
                    string afterVal = (SafeValue(cNow) ?? "").Trim();
                    if (IsComposerEmptyOrPlaceholder(afterVal)) {
                        cleared = true;
                        break;
                    }
                    if (promptTrim.Length >= 20 && afterVal.Length <= 15 && !promptTrim.StartsWith(afterVal, StringComparison.OrdinalIgnoreCase)) {
                        cleared = true;
                        break;
                    }
                }
                if (!cleared) {
                    EmitAndExit(ErrorResult(14, "MAYBE_SENT: 已點擊傳送但輸入框未於 4s 內清空，禁止自動重派"));
                }
                string finalConvId = selectedConvId;
                if (openingNew || string.IsNullOrWhiteSpace(finalConvId)) {
                    for (int i = 0; i < 80; i++) {
                        Thread.Sleep(250);
                        AutomationElement freshDoc = FindRootWebArea(AutomationElement.FromHandle(mainHwnd)) ?? webDoc;
                        string fromUrl = GetCurrentConvId(freshDoc);
                        if (!string.IsNullOrEmpty(fromUrl) && (openingNew ? !beforeIds.Contains(fromUrl) : true)) {
                            finalConvId = fromUrl;
                            break;
                        }
                        foreach (string id in ListSidebarConvIds(freshDoc)) {
                            if (!beforeIds.Contains(id)) {
                                finalConvId = id;
                                break;
                            }
                        }
                        if (!string.IsNullOrEmpty(finalConvId)) break;
                    }
                }
                var okRes = MakeResult(true, 0);
                okRes["conv_id"] = finalConvId;
                okRes["dispatch_mode"] = openingNew ? "new_task" : (cmd == "continue-conv" ? "continue" : "reuse");
                if (cmd == "continue-conv") okRes["continued"] = true;
                if (!string.IsNullOrEmpty(mountDir)) okRes["mount_dir"] = CanonicalPath(mountDir);
                if (!string.IsNullOrEmpty(curModel)) okRes["model_tier"] = curModel;
                okRes["model_changed"] = modelChanged;
                EmitAndExit(okRes);
            }

            EmitAndExit(ErrorResult(2, "不支援的子命令：" + cmd));
        }
    }
}
