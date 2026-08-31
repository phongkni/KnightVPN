using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace KnightVPN.Client
{
    internal sealed class KnightVpnProfile
    {
        public string Name { get; set; }
        public string Server { get; set; }
        public int Port { get; set; }
        public string Username { get; set; }
        public string Fingerprint { get; set; }
        public string HealthTarget { get; set; }
        public string DnsTestName { get; set; }
        public bool SavePassword { get; set; }
        public string Password { get; set; }
        public bool AutoReconnect { get; set; }
        public bool AutomaticRekey { get; set; }
        public bool PersistentConnection { get; set; }
    }

    internal sealed class KnightVpnAppSettings
    {
        public string PreferredLanguage { get; set; }
        public bool EnableBalloonMessages { get; set; }
        public bool StartWithWindows { get; set; }
        public bool StartMinimized { get; set; }
        public string SelectedProfileName { get; set; }
    }

    internal sealed class KnightVpnProfileCatalog
    {
        public KnightVpnProfileCatalog()
        {
            Profiles = new List<KnightVpnProfile>();
            AppSettings = new KnightVpnAppSettings();
        }

        public List<KnightVpnProfile> Profiles { get; private set; }
        public KnightVpnAppSettings AppSettings { get; private set; }

        public KnightVpnProfile Find(string name)
        {
            if (string.IsNullOrWhiteSpace(name))
                return null;
            for (int i = 0; i < Profiles.Count; i++)
            {
                KnightVpnProfile profile = Profiles[i];
                if (profile != null && string.Equals(profile.Name, name, StringComparison.OrdinalIgnoreCase))
                    return profile;
            }
            return null;
        }

        public KnightVpnProfile SelectedProfile
        {
            get
            {
                KnightVpnProfile selected = Find(AppSettings.SelectedProfileName);
                if (selected != null)
                    return selected;
                return Profiles.Count == 0 ? null : Profiles[0];
            }
        }
    }

    internal static class KnightVpnProfileStore
    {
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("KnightVPN.Profile.v1");

        public static string DataDirectory
        {
            get
            {
                return Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                    "KnightVPN");
            }
        }

        public static string CatalogPath
        {
            get { return Path.Combine(DataDirectory, "profiles.xml"); }
        }

        public static string LegacyProfilePath
        {
            get { return Path.Combine(DataDirectory, "profile.xml"); }
        }

        // Kept for diagnostics/backward compatibility with Phase 13 documentation.
        public static string ProfilePath
        {
            get { return CatalogPath; }
        }

        public static KnightVpnProfileCatalog LoadCatalog()
        {
            try
            {
                if (File.Exists(CatalogPath))
                {
                    KnightVpnProfileCatalog catalog = LoadCatalogFile(CatalogPath);
                    EnsureValidCatalog(catalog);
                    return catalog;
                }
            }
            catch
            {
                // Fall through to the legacy/default recovery path.
            }

            KnightVpnProfileCatalog migrated = new KnightVpnProfileCatalog();
            KnightVpnProfile legacy = null;
            string preferredLanguage = UiLanguage.Automatic;
            bool balloonMessages = false;

            try
            {
                legacy = LoadLegacyProfile(out preferredLanguage, out balloonMessages);
            }
            catch
            {
                legacy = null;
            }

            if (legacy == null)
                legacy = CreateDefault("Default");

            legacy.Name = MakeUniqueName(migrated, string.IsNullOrWhiteSpace(legacy.Name) ? "Default" : legacy.Name, null);
            migrated.Profiles.Add(legacy);
            migrated.AppSettings.PreferredLanguage = UiLanguage.Normalize(preferredLanguage);
            migrated.AppSettings.EnableBalloonMessages = balloonMessages;
            migrated.AppSettings.StartWithWindows = false;
            migrated.AppSettings.StartMinimized = false;
            migrated.AppSettings.SelectedProfileName = legacy.Name;
            EnsureValidCatalog(migrated);

            try { SaveCatalog(migrated); } catch { }
            return migrated;
        }

        public static void SaveCatalog(KnightVpnProfileCatalog catalog)
        {
            if (catalog == null)
                return;

            EnsureValidCatalog(catalog);
            if (!Directory.Exists(DataDirectory))
                Directory.CreateDirectory(DataDirectory);

            XmlWriterSettings settings = new XmlWriterSettings
            {
                Encoding = new UTF8Encoding(false),
                Indent = true,
                OmitXmlDeclaration = false
            };

            string temp = CatalogPath + ".tmp";
            using (XmlWriter writer = XmlWriter.Create(temp, settings))
            {
                writer.WriteStartDocument();
                writer.WriteStartElement("KnightVPNProfiles");
                writer.WriteAttributeString("version", "5");
                writer.WriteAttributeString("selected", catalog.AppSettings.SelectedProfileName ?? string.Empty);

                writer.WriteStartElement("ApplicationSettings");
                Write(writer, "PreferredLanguage", UiLanguage.Normalize(catalog.AppSettings.PreferredLanguage));
                Write(writer, "EnableBalloonMessages", catalog.AppSettings.EnableBalloonMessages ? "true" : "false");
                Write(writer, "StartWithWindows", catalog.AppSettings.StartWithWindows ? "true" : "false");
                Write(writer, "StartMinimized", catalog.AppSettings.StartMinimized ? "true" : "false");
                writer.WriteEndElement();

                writer.WriteStartElement("Profiles");
                for (int i = 0; i < catalog.Profiles.Count; i++)
                {
                    KnightVpnProfile profile = catalog.Profiles[i];
                    if (profile == null) continue;
                    writer.WriteStartElement("Profile");
                    writer.WriteAttributeString("name", profile.Name ?? string.Empty);
                    WriteProfile(writer, profile);
                    writer.WriteEndElement();
                }
                writer.WriteEndElement();
                writer.WriteEndElement();
                writer.WriteEndDocument();
            }

            ReplaceFile(temp, CatalogPath);
        }

        public static KnightVpnProfile CreateDefault(string name)
        {
            return new KnightVpnProfile
            {
                Name = NormalizeProfileName(name),
                Server = "hcm-fw01.knight.com.vn",
                Port = 4090,
                Username = string.Empty,
                Fingerprint = string.Empty,
                HealthTarget = string.Empty,
                DnsTestName = string.Empty,
                SavePassword = false,
                Password = string.Empty,
                AutoReconnect = true,
                AutomaticRekey = true,
                PersistentConnection = false
            };
        }

        public static KnightVpnProfile Clone(KnightVpnProfile source, string newName)
        {
            if (source == null)
                return CreateDefault(newName);
            return new KnightVpnProfile
            {
                Name = NormalizeProfileName(newName),
                Server = source.Server,
                Port = source.Port,
                Username = source.Username,
                Fingerprint = source.Fingerprint,
                HealthTarget = source.HealthTarget,
                DnsTestName = source.DnsTestName,
                SavePassword = source.SavePassword,
                Password = source.SavePassword ? source.Password : string.Empty,
                AutoReconnect = source.AutoReconnect,
                AutomaticRekey = source.AutomaticRekey,
                PersistentConnection = source.PersistentConnection
            };
        }

        public static string MakeUniqueName(KnightVpnProfileCatalog catalog, string requestedName, string currentName)
        {
            string baseName = NormalizeProfileName(requestedName);
            if (baseName.Length == 0) baseName = "Connection";
            string candidate = baseName;
            int suffix = 2;
            while (NameExists(catalog, candidate, currentName))
            {
                candidate = baseName + " " + suffix.ToString();
                suffix++;
            }
            return candidate;
        }

        private static bool NameExists(KnightVpnProfileCatalog catalog, string name, string currentName)
        {
            if (catalog == null) return false;
            for (int i = 0; i < catalog.Profiles.Count; i++)
            {
                KnightVpnProfile profile = catalog.Profiles[i];
                if (profile == null) continue;
                if (!string.IsNullOrEmpty(currentName) && string.Equals(profile.Name, currentName, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (string.Equals(profile.Name, name, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static KnightVpnProfileCatalog LoadCatalogFile(string path)
        {
            XmlDocument document = new XmlDocument();
            document.Load(path);
            XmlElement root = document.DocumentElement;
            if (root == null || !string.Equals(root.Name, "KnightVPNProfiles", StringComparison.Ordinal))
                throw new InvalidDataException("Unexpected KnightVPN profile catalog root element.");

            KnightVpnProfileCatalog catalog = new KnightVpnProfileCatalog();
            catalog.AppSettings.SelectedProfileName = root.GetAttribute("selected") ?? string.Empty;

            XmlElement settings = root.SelectSingleNode("ApplicationSettings") as XmlElement;
            catalog.AppSettings.PreferredLanguage = UiLanguage.Normalize(settings == null ? UiLanguage.Automatic : Read(settings, "PreferredLanguage", UiLanguage.Automatic));
            catalog.AppSettings.EnableBalloonMessages = settings == null ? false : ReadBool(settings, "EnableBalloonMessages", false);
            catalog.AppSettings.StartWithWindows = settings != null && ReadBool(settings, "StartWithWindows", false);
            catalog.AppSettings.StartMinimized = settings != null && ReadBool(settings, "StartMinimized", false);

            XmlNodeList profileNodes = root.SelectNodes("Profiles/Profile");
            if (profileNodes != null)
            {
                foreach (XmlNode node in profileNodes)
                {
                    XmlElement element = node as XmlElement;
                    if (element == null) continue;
                    KnightVpnProfile profile = ReadProfile(element);
                    profile.Name = NormalizeProfileName(element.GetAttribute("name"));
                    if (profile.Name.Length == 0)
                        profile.Name = "Connection";
                    profile.Name = MakeUniqueName(catalog, profile.Name, null);
                    catalog.Profiles.Add(profile);
                }
            }
            return catalog;
        }

        private static KnightVpnProfile LoadLegacyProfile(out string preferredLanguage, out bool balloonMessages)
        {
            preferredLanguage = UiLanguage.Automatic;
            balloonMessages = false;
            if (!File.Exists(LegacyProfilePath))
                return null;

            XmlDocument document = new XmlDocument();
            document.Load(LegacyProfilePath);
            XmlElement root = document.DocumentElement;
            if (root == null || !string.Equals(root.Name, "KnightVPNProfile", StringComparison.Ordinal))
                return null;

            KnightVpnProfile profile = ReadProfile(root);
            profile.Name = "Default";
            preferredLanguage = UiLanguage.Normalize(Read(root, "PreferredLanguage", UiLanguage.Automatic));
            balloonMessages = ReadBool(root, "EnableBalloonMessages", false);
            return profile;
        }

        private static KnightVpnProfile ReadProfile(XmlElement root)
        {
            KnightVpnProfile profile = CreateDefault("Connection");
            profile.Server = Read(root, "Server", profile.Server);
            int port;
            if (int.TryParse(Read(root, "Port", profile.Port.ToString()), out port) && port >= 1 && port <= 65535)
                profile.Port = port;
            profile.Username = Read(root, "Username", string.Empty);
            profile.Fingerprint = Read(root, "Fingerprint", string.Empty);
            profile.HealthTarget = Read(root, "HealthTarget", string.Empty);
            profile.DnsTestName = Read(root, "DnsTestName", string.Empty);
            profile.SavePassword = ReadBool(root, "SavePassword", false);
            profile.AutoReconnect = ReadBool(root, "AutoReconnect", true);
            profile.AutomaticRekey = ReadBool(root, "AutomaticRekey", true);
            profile.PersistentConnection = ReadBool(root, "PersistentConnection", false);
            if (profile.SavePassword)
                profile.Password = Unprotect(Read(root, "ProtectedPassword", string.Empty));
            return profile;
        }

        private static void WriteProfile(XmlWriter writer, KnightVpnProfile profile)
        {
            Write(writer, "Server", profile.Server);
            Write(writer, "Port", profile.Port.ToString());
            Write(writer, "Username", profile.Username);
            Write(writer, "Fingerprint", profile.Fingerprint);
            Write(writer, "HealthTarget", profile.HealthTarget);
            Write(writer, "DnsTestName", profile.DnsTestName);
            Write(writer, "SavePassword", profile.SavePassword ? "true" : "false");
            Write(writer, "AutoReconnect", profile.AutoReconnect ? "true" : "false");
            Write(writer, "AutomaticRekey", profile.AutomaticRekey ? "true" : "false");
            Write(writer, "PersistentConnection", profile.PersistentConnection ? "true" : "false");
            Write(writer, "ProtectedPassword", profile.SavePassword ? Protect(profile.Password) : string.Empty);
        }

        private static void EnsureValidCatalog(KnightVpnProfileCatalog catalog)
        {
            if (catalog.AppSettings == null)
                throw new InvalidDataException("Missing application settings.");

            catalog.AppSettings.PreferredLanguage = UiLanguage.Normalize(catalog.AppSettings.PreferredLanguage);

            if (catalog.Profiles.Count == 0)
                catalog.Profiles.Add(CreateDefault("Default"));

            HashSet<string> usedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < catalog.Profiles.Count; i++)
            {
                KnightVpnProfile profile = catalog.Profiles[i];
                if (profile == null)
                {
                    profile = CreateDefault("Connection");
                    catalog.Profiles[i] = profile;
                }
                string baseName = NormalizeProfileName(profile.Name);
                if (baseName.Length == 0) baseName = "Connection";
                string candidateName = baseName;
                int suffix = 2;
                while (usedNames.Contains(candidateName))
                {
                    candidateName = baseName + " " + suffix.ToString();
                    suffix++;
                }
                profile.Name = candidateName;
                usedNames.Add(candidateName);
                if (profile.Port < 1 || profile.Port > 65535) profile.Port = 4090;
                if (profile.Server == null) profile.Server = string.Empty;
                if (profile.Username == null) profile.Username = string.Empty;
                if (profile.Fingerprint == null) profile.Fingerprint = string.Empty;
                if (profile.HealthTarget == null) profile.HealthTarget = string.Empty;
                if (profile.DnsTestName == null) profile.DnsTestName = string.Empty;
                if (profile.Password == null) profile.Password = string.Empty;
            }

            KnightVpnProfile selected = catalog.Find(catalog.AppSettings.SelectedProfileName);
            if (selected == null)
                catalog.AppSettings.SelectedProfileName = catalog.Profiles[0].Name;
        }

        private static string NormalizeProfileName(string value)
        {
            value = (value ?? string.Empty).Trim();
            if (value.Length > 64) value = value.Substring(0, 64).Trim();
            return value;
        }

        private static string Protect(string value)
        {
            if (string.IsNullOrEmpty(value))
                return string.Empty;
            byte[] clear = Encoding.UTF8.GetBytes(value);
            byte[] encrypted = null;
            try
            {
                encrypted = ProtectedData.Protect(clear, Entropy, DataProtectionScope.CurrentUser);
                return Convert.ToBase64String(encrypted);
            }
            finally
            {
                Array.Clear(clear, 0, clear.Length);
                if (encrypted != null) Array.Clear(encrypted, 0, encrypted.Length);
            }
        }

        private static string Unprotect(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return string.Empty;
            byte[] encrypted = null;
            byte[] clear = null;
            try
            {
                encrypted = Convert.FromBase64String(value);
                clear = ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.CurrentUser);
                return Encoding.UTF8.GetString(clear);
            }
            catch
            {
                return string.Empty;
            }
            finally
            {
                if (encrypted != null) Array.Clear(encrypted, 0, encrypted.Length);
                if (clear != null) Array.Clear(clear, 0, clear.Length);
            }
        }

        private static void ReplaceFile(string temp, string destination)
        {
            if (File.Exists(destination))
            {
                string backup = destination + ".bak";
                try { File.Replace(temp, destination, backup, true); }
                catch
                {
                    File.Delete(destination);
                    File.Move(temp, destination);
                }
                try { if (File.Exists(backup)) File.Delete(backup); } catch { }
            }
            else
            {
                File.Move(temp, destination);
            }
        }

        private static string Read(XmlElement root, string name, string fallback)
        {
            XmlNode node = root.SelectSingleNode(name);
            return node == null ? fallback : (node.InnerText ?? string.Empty);
        }

        private static bool ReadBool(XmlElement root, string name, bool fallback)
        {
            bool value;
            return bool.TryParse(Read(root, name, fallback ? "true" : "false"), out value) ? value : fallback;
        }

        private static void Write(XmlWriter writer, string name, string value)
        {
            writer.WriteElementString(name, value ?? string.Empty);
        }
    }
}
