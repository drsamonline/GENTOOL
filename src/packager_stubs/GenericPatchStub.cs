using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("GentoolPatchStub")]
[assembly: AssemblyCompany("Dr. Sohil Momin, BHMS")]
[assembly: AssemblyProduct("gentool")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Dr. Sohil Momin, BHMS")]

namespace GentoolPatch
{
    internal class SubStream : Stream
    {
        private readonly Stream _base;
        private readonly long _offset;
        private readonly long _length;
        private long _pos;

        public SubStream(Stream baseStream, long offset, long length)
        {
            _base = baseStream;
            _offset = offset;
            _length = length;
        }

        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return true; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { return _length; } }
        public override long Position { get { return _pos; } set { Seek(value, SeekOrigin.Begin); } }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            long rem = _length - _pos;
            if (rem <= 0) return 0;
            if (count > rem) count = (int)rem;
            long want = _offset + _pos;
            if (_base.Position != want) _base.Position = want;
            int n = _base.Read(buffer, offset, count);
            _pos += n;
            return n;
        }
        public override long Seek(long offset, SeekOrigin origin)
        {
            long t = origin == SeekOrigin.Begin ? offset : (origin == SeekOrigin.Current ? _pos + offset : _length + offset);
            _pos = Math.Max(0, Math.Min(_length, t));
            return _pos;
        }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
    }

    public class PatchConfig
    {
        public string AppName = "LegacyApp";
        public string DefaultDir = @"C:\LegacyApp";
        public string MarkerExe = "app.exe";
        public string IniFile = "";
    }

    public class PatchForm : Form
    {
        private const string Magic = "GTPK2026";
        private static readonly string _GentoolAttribution = "GENTOOL::Dr. Sohil Momin, BHMS";
        private readonly string _selfPath;
        private readonly long _payloadOffset;
        private readonly long _payloadLength;
        private readonly PatchConfig _cfg;

        private TextBox _txtPath;
        private CheckBox _chkBackup;
        private Button _btnAction;
        private Button _btnClose;
        private Panel _pageMain;
        private Panel _pageProgress;
        private Panel _pageFinish;
        private ProgressBar _progress;
        private Label _lblStatus;
        private TextBox _txtLog;
        private bool _patching;
        private bool _finished;

        public PatchForm(string selfPath, long payloadOffset, long payloadLength, PatchConfig cfg)
        {
            _selfPath = selfPath;
            _payloadOffset = payloadOffset;
            _payloadLength = payloadLength;
            _cfg = cfg;
            InitUI();
        }

        private void InitUI()
        {
            Text = _cfg.AppName + " Compatibility Patch";
            ClientSize = new Size(560, 360);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9.5f);

            var header = new Panel { Dock = DockStyle.Top, Height = 64, BackColor = Color.FromArgb(24, 64, 110) };
            header.Controls.Add(new Label { Text = _cfg.AppName + " In-Place Patch", ForeColor = Color.White, Font = new Font("Segoe UI", 13.5f, FontStyle.Bold), Location = new Point(20, 10), AutoSize = true });
            header.Controls.Add(new Label { Text = "Applies updates and Windows 10/11 fixes with backup", ForeColor = Color.FromArgb(205, 224, 245), Location = new Point(22, 38), AutoSize = true });
            Controls.Add(header);

            Controls.Add(new Panel { BackColor = Color.LightGray, Location = new Point(0, 306), Size = new Size(560, 1) });
            _btnAction = new Button { Text = "Apply Patch", Location = new Point(364, 319), Size = new Size(92, 28) };
            _btnClose = new Button { Text = "Cancel", Location = new Point(464, 319), Size = new Size(84, 28) };
            _btnAction.Click += OnActionClick;
            _btnClose.Click += (s, e) => { if (!_patching) Close(); };
            Controls.Add(_btnAction);
            Controls.Add(_btnClose);

            _pageMain = new Panel { Location = new Point(20, 78), Size = new Size(520, 218) };
            _pageMain.Controls.Add(new Label { Text = "Installed " + _cfg.AppName + " Folder:", Location = new Point(0, 14), AutoSize = true, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) });
            _txtPath = new TextBox { Text = _cfg.DefaultDir, Location = new Point(0, 42), Size = new Size(424, 25) };
            var btnBrowse = new Button { Text = "Browse...", Location = new Point(432, 41), Size = new Size(86, 27) };
            btnBrowse.Click += (s, e) => { using (var fbd = new FolderBrowserDialog { SelectedPath = _txtPath.Text }) { if (fbd.ShowDialog(this) == DialogResult.OK) _txtPath.Text = fbd.SelectedPath; } };
            _chkBackup = new CheckBox { Text = "Back up overwritten files before patching", Checked = true, Location = new Point(0, 88), AutoSize = true };
            _pageMain.Controls.AddRange(new Control[] { _txtPath, btnBrowse, _chkBackup });
            Controls.Add(_pageMain);

            _pageProgress = new Panel { Location = new Point(20, 78), Size = new Size(520, 218), Visible = false };
            _lblStatus = new Label { Text = "Applying patch...", Location = new Point(0, 24), Size = new Size(520, 24), Font = new Font("Segoe UI", 10f, FontStyle.Bold) };
            _progress = new ProgressBar { Location = new Point(0, 60), Size = new Size(520, 24) };
            _pageProgress.Controls.AddRange(new Control[] { _lblStatus, _progress });
            Controls.Add(_pageProgress);

            _pageFinish = new Panel { Location = new Point(20, 78), Size = new Size(520, 218), Visible = false };
            _txtLog = new TextBox { Location = new Point(0, 8), Size = new Size(520, 200), Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 8.5f) };
            _pageFinish.Controls.Add(_txtLog);
            Controls.Add(_pageFinish);
        }

        private void OnActionClick(object sender, EventArgs e)
        {
            if (_finished) { Close(); return; }
            if (_patching) return;
            string dir = Path.GetFullPath(_txtPath.Text.Trim());
            if (!File.Exists(Path.Combine(dir, _cfg.MarkerExe.Replace('/', '\\'))))
            {
                MessageBox.Show(this, "Marker executable not found in:\r\n" + dir, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            bool bak = _chkBackup.Checked;
            _patching = true; _btnAction.Enabled = false; _btnClose.Enabled = false;
            _pageMain.Visible = false; _pageProgress.Visible = true;

            new Thread(() =>
            {
                try
                {
                    string rep = ApplyPatch(_selfPath, _payloadOffset, _payloadLength, _cfg, dir, bak, pct =>
                    {
                        BeginInvoke((Action)(() => { _progress.Value = Math.Max(0, Math.Min(100, pct)); _lblStatus.Text = "Patching... " + pct + "%"; }));
                    });
                    BeginInvoke((Action)(() => { _patching = false; _finished = true; _pageProgress.Visible = false; _pageFinish.Visible = true; _txtLog.Text = rep; _btnAction.Text = "Close"; _btnAction.Enabled = true; _btnClose.Visible = false; }));
                }
                catch (Exception ex)
                {
                    BeginInvoke((Action)(() => { _patching = false; _pageProgress.Visible = false; _pageMain.Visible = true; _btnAction.Enabled = true; _btnClose.Enabled = true; MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error); }));
                }
            }) { IsBackground = true }.Start();
        }

        private static string ExtractJsonString(string json, string key, string fallback)
        {
            Match m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
            if (!m.Success) return fallback;
            return Regex.Replace(m.Groups[1].Value, @"\\([\\""/bfnrt])", mm =>
            {
                switch (mm.Groups[1].Value)
                {
                    case "\\": return "\\";
                    case "\"": return "\"";
                    case "/": return "/";
                    case "b": return "\b";
                    case "f": return "\f";
                    case "n": return "\n";
                    case "r": return "\r";
                    case "t": return "\t";
                    default: return mm.Groups[1].Value;
                }
            });
        }

        private static PatchConfig ReadConfig(string selfPath, long payloadOffset, long payloadLength)
        {
            var cfg = new PatchConfig();
            using (var fs = new FileStream(selfPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1048576))
            using (var sub = new SubStream(fs, payloadOffset, payloadLength))
            using (var zip = new ZipArchive(sub, ZipArchiveMode.Read))
            {
                ZipArchiveEntry e = zip.GetEntry("__gentool_patch__.json");
                if (e != null)
                {
                    using (var sr = new StreamReader(e.Open(), Encoding.UTF8))
                    {
                        string j = sr.ReadToEnd();
                        cfg.AppName = ExtractJsonString(j, "app_name", cfg.AppName);
                        cfg.DefaultDir = ExtractJsonString(j, "default_dir", cfg.DefaultDir);
                        cfg.MarkerExe = ExtractJsonString(j, "marker_exe", cfg.MarkerExe);
                        cfg.IniFile = ExtractJsonString(j, "ini_file", cfg.IniFile);
                    }
                }
            }
            return cfg;
        }

        private static string Sha256File(string path)
        {
            using (var sha = SHA256.Create())
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 262144))
            {
                byte[] h = sha.ComputeHash(fs);
                var sb = new StringBuilder(64);
                foreach (byte b in h) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        public static string ApplyPatch(string selfPath, long payloadOffset, long payloadLength, PatchConfig cfg, string targetDir, bool makeBackup, Action<int> progressCb)
        {
            string fullTarget = Path.GetFullPath(targetDir).TrimEnd('\\') + "\\";
            string markerPath = Path.Combine(targetDir, cfg.MarkerExe.Replace('/', '\\'));
            if (!File.Exists(markerPath)) throw new FileNotFoundException("Marker executable not found: " + markerPath);

            string backupRoot = Path.Combine(targetDir, "_patch_backup_" + DateTime.Now.ToString("yyyyMMdd_HHmmss"));
            bool backupCreated = false;
            var log = new StringBuilder();
            int updated = 0, skipped = 0;

            using (var fs = new FileStream(selfPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1048576))
            using (var sub = new SubStream(fs, payloadOffset, payloadLength))
            using (var zip = new ZipArchive(sub, ZipArchiveMode.Read))
            {
                ZipArchiveEntry mf = zip.GetEntry("manifest.txt");
                if (mf == null) throw new InvalidDataException("manifest.txt missing from patch archive.");
                var lines = new List<string>();
                using (var sr = new StreamReader(mf.Open(), Encoding.UTF8))
                {
                    string ln;
                    while ((ln = sr.ReadLine()) != null)
                        if (!string.IsNullOrWhiteSpace(ln) && !ln.StartsWith("#")) lines.Add(ln);
                }

                for (int i = 0; i < lines.Count; i++)
                {
                    string[] parts = lines[i].Split('|');
                    if (parts.Length < 5) continue;
                    string rel = parts[0], zipEnt = parts[1], policy = parts[2];
                    long sz = long.Parse(parts[3]);
                    string sha = parts[4];

                    string destPath = Path.GetFullPath(Path.Combine(targetDir, rel.Replace('/', '\\')));
                    if (!destPath.StartsWith(fullTarget, StringComparison.OrdinalIgnoreCase)) continue;

                    bool exists = File.Exists(destPath);
                    if (policy == "create_if_missing" && exists) { skipped++; continue; }
                    if (exists && new FileInfo(destPath).Length == sz && Sha256File(destPath) == sha) { skipped++; continue; }

                    ZipArchiveEntry ze = zip.GetEntry(zipEnt);
                    if (ze == null) throw new InvalidDataException("Missing entry: " + zipEnt);

                    if (exists && makeBackup)
                    {
                        string bp = Path.Combine(backupRoot, rel.Replace('/', '\\'));
                        string bpDir = Path.GetDirectoryName(bp);
                        if (!string.IsNullOrEmpty(bpDir)) Directory.CreateDirectory(bpDir);
                        File.Copy(destPath, bp, true);
                        backupCreated = true;
                    }
                    if (exists) { try { File.SetAttributes(destPath, File.GetAttributes(destPath) & ~FileAttributes.ReadOnly); } catch { } }
                    string parent = Path.GetDirectoryName(destPath);
                    if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                    ze.ExtractToFile(destPath, true);
                    updated++;
                    log.AppendLine("[PATCHED] " + rel);

                    if (progressCb != null && lines.Count > 0) progressCb(((i + 1) * 100) / lines.Count);
                }
            }

            if (!string.IsNullOrEmpty(cfg.IniFile))
            {
                string iniPath = Path.Combine(targetDir, cfg.IniFile.Replace('/', '\\'));
                if (File.Exists(iniPath))
                {
                    try { File.SetAttributes(iniPath, File.GetAttributes(iniPath) & ~FileAttributes.ReadOnly); } catch { }
                    string[] lines = File.ReadAllLines(iniPath, Encoding.GetEncoding(1252));
                    var outLines = new List<string>(lines.Length);
                    var coordRe = new Regex(@"^([A-Za-z0-9_.\-]*(?:Hor|Vert|Left|Top|PosX|PosY|X|Y))\s*=\s*(-?\d+)\s*$", RegexOptions.IgnoreCase);
                    bool changed = false;
                    foreach (string ln in lines)
                    {
                        if (string.IsNullOrWhiteSpace(ln)) { changed = true; continue; }
                        string cur = ln;
                        var m = coordRe.Match(cur.Trim());
                        if (m.Success)
                        {
                            long val;
                            if (long.TryParse(m.Groups[2].Value, out val) && Math.Abs(val) >= 3200)
                            {
                                string k = m.Groups[1].Value;
                                bool isVert = k.EndsWith("vert", StringComparison.OrdinalIgnoreCase)
                                    || k.EndsWith("top", StringComparison.OrdinalIgnoreCase)
                                    || k.EndsWith("posy", StringComparison.OrdinalIgnoreCase)
                                    || k.EndsWith("y", StringComparison.OrdinalIgnoreCase);
                                cur = k + "=" + (isVert ? "80" : "40");
                                changed = true;
                            }
                        }
                        outLines.Add(cur);
                    }
                    if (changed)
                    {
                        if (makeBackup)
                        {
                            string bp = Path.Combine(backupRoot, cfg.IniFile.Replace('/', '\\'));
                            string bpDir = Path.GetDirectoryName(bp);
                            if (!string.IsNullOrEmpty(bpDir)) Directory.CreateDirectory(bpDir);
                            File.Copy(iniPath, bp, true);
                            backupCreated = true;
                        }
                        File.WriteAllLines(iniPath, outLines.ToArray(), Encoding.GetEncoding(1252));
                        log.AppendLine("[INI] Cleaned " + cfg.IniFile);
                    }
                }
            }

            log.AppendLine(string.Format("Summary: {0} updated, {1} skipped/unchanged.", updated, skipped));
            if (backupCreated) log.AppendLine("Backup: " + backupRoot);
            return log.ToString();
        }

        [STAThread]
        public static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            string selfPath = Process.GetCurrentProcess().MainModule.FileName;
            bool silent = false, noBackup = false;
            string argDir = null;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i].Equals("/S", StringComparison.OrdinalIgnoreCase) || args[i].Equals("/SILENT", StringComparison.OrdinalIgnoreCase)) silent = true;
                else if (args[i].StartsWith("/D=", StringComparison.OrdinalIgnoreCase)) argDir = args[i].Substring(3).Trim('"');
                else if (args[i].StartsWith("--target=", StringComparison.OrdinalIgnoreCase)) argDir = args[i].Substring(9).Trim('"');
                else if (args[i].Equals("/NOBACKUP", StringComparison.OrdinalIgnoreCase)) noBackup = true;
            }

            long off = -1, len = 0;
            using (var fs = new FileStream(selfPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (fs.Length > 16)
                {
                    fs.Position = fs.Length - 16;
                    byte[] footer = new byte[16];
                    fs.Read(footer, 0, 16);
                    if (Encoding.ASCII.GetString(footer, 8, 8) == Magic) { off = BitConverter.ToInt64(footer, 0); len = (fs.Length - 16) - off; }
                }
            }
            if (off <= 0 || len <= 0) return 1;
            PatchConfig cfg = ReadConfig(selfPath, off, len);
            if (silent)
            {
                try
                {
                    ApplyPatch(selfPath, off, len, cfg, string.IsNullOrEmpty(argDir) ? cfg.DefaultDir : argDir, !noBackup, null);
                    return 0;
                }
                catch (Exception ex)
                {
                    try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "gentool_patch_error.log"), ex.ToString()); } catch { }
                    return 1;
                }
            }
            Application.Run(new PatchForm(selfPath, off, len, cfg));
            return 0;
        }
    }
}
