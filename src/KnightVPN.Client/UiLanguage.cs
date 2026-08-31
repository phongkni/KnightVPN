using System;
using System.Collections.Generic;
using System.Globalization;

namespace KnightVPN.Client
{
    internal static class UiLanguage
    {
        public const string Automatic = "Automatic";
        public const string English = "English";
        public const string Vietnamese = "Vietnamese";

        private static readonly Dictionary<string, string> EnglishText = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "MainTitle", "KnightVPN Client" },
            { "MainWindowTitle", "KnightVPN Client" },
            { "Ready", "Ready" },
            { "Disconnected", "Disconnected" },

            { "Connection", "Connection:" },
            { "NewConnection", "New..." },
            { "RenameConnection", "Rename..." },
            { "DeleteConnection", "Delete" },
            { "ConnectionName", "Connection name:" },
            { "ConnectionNameRequired", "Please enter a connection name." },
            { "DeleteConnectionConfirm", "Delete the selected connection profile?" },
            { "CannotDeleteLastProfile", "At least one connection profile must remain." },
            { "StartWithWindows", "Start KnightVPN with Windows" },
            { "StartMinimized", "Start minimized to system tray" },
            { "StartupTaskError", "Windows startup could not be updated." },
            { "Diagnostics", "Diagnostics..." },
            { "DiagnosticsTitle", "KnightVPN Diagnostics" },
            { "Refresh", "Refresh" },
            { "SaveLog", "Save log..." },
            { "Close", "Close" },
            { "About", "About..." },
            { "AboutTitle", "About KnightVPN Client" },
            { "AboutSubtitle", "Kerio :4090 compatible Windows VPN client" },
            { "Version", "Version" },
            { "Architecture", "Architecture" },
            { "ProfilesFile", "Profiles file" },
            { "NotLoaded", "not loaded" },
            { "TrayDiagnostics", "Diagnostics..." },
            { "TrayAbout", "About..." },
            { "Server", "Server:" },
            { "Port", "Port:" },
            { "Username", "Username:" },
            { "Password", "Password:" },
            { "Fingerprint", "Fingerprint:" },
            { "HealthTarget", "Health target:" },
            { "DnsTestName", "DNS test name:" },
            { "SavePassword", "Save password" },
            { "PersistentConnection", "Persistent connection" },
            { "AutoReconnect", "Auto reconnect" },
            { "AutomaticRekey", "Automatic Kerio re-key (32 MiB)" },
            { "AllowUntrustedProbe", "Allow untrusted certificate for PROBE only" },
            { "Probe", "Probe TLS / VERSION" },
            { "Connect", "Connect" },
            { "Disconnect", "Disconnect" },
            { "Settings", "Settings..." },
            { "CopyLog", "Copy log" },
            { "Note", "Phase 15; Windows Service VPN engine; Close minimizes to tray; ';' enables failover." },
            { "SettingsTitle", "KnightVPN Client Settings" },
            { "PreferredLanguage", "Preferred Language:" },
            { "EnableBalloon", "Enable balloon messages" },
            { "Ok", "OK" },
            { "Cancel", "Cancel" },
            { "AutomaticLanguage", "Automatic" },
            { "EnglishLanguage", "English" },
            { "VietnameseLanguage", "Tiếng Việt" },
            { "TrayOpen", "Open KnightVPN" },
            { "TrayConnect", "Connect" },
            { "TrayDisconnect", "Disconnect" },
            { "TraySettings", "Settings..." },
            { "TrayExit", "Exit" },
            { "BalloonConnectedTitle", "KnightVPN connected" },
            { "BalloonConnectedText", "VPN tunnel is connected and ready." },
            { "BalloonDisconnectedTitle", "KnightVPN disconnected" },
            { "BalloonDisconnectedText", "VPN tunnel has been disconnected." },
            { "BalloonReconnectTitle", "KnightVPN reconnecting" },
            { "BalloonReconnectText", "The connection was interrupted. KnightVPN will reconnect automatically." },
            { "BalloonMinimizedTitle", "KnightVPN is still running" },
            { "BalloonMinimizedText", "Double-click the tray icon to open KnightVPN." },
            { "PersistentNeedsPassword", "Persistent connection requires Save password and a valid certificate fingerprint." },
            { "SettingsSaved", "Settings saved." },
            { "ValidationUsername", "Please enter the Kerio VPN username." },
            { "ValidationPassword", "Please enter the Kerio VPN password." },
            { "ValidationFingerprint", "KnightVPN will not send credentials without certificate pinning.\r\n\r\nFirst click 'Probe TLS / VERSION' to copy the server SHA-256 fingerprint." },
            { "ValidationFingerprintTitle", "Certificate fingerprint required" },
            { "ValidationServer", "Please enter one or more Kerio VPN servers. Separate multiple servers with ';'." },
            { "ValidationPort", "Port must be between 1 and 65535." },
            { "Connecting", "Connecting..." },
            { "Disconnecting", "Disconnecting..." },
            { "Reconnecting", "Reconnecting..." },
            { "Connected", "Connected" }
        };

        private static readonly Dictionary<string, string> VietnameseText = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "MainTitle", "KnightVPN Client" },
            { "MainWindowTitle", "KnightVPN Client" },
            { "Ready", "Sẵn sàng" },
            { "Disconnected", "Đã ngắt kết nối" },

            { "Connection", "Kết nối:" },
            { "NewConnection", "Thêm..." },
            { "RenameConnection", "Đổi tên..." },
            { "DeleteConnection", "Xóa" },
            { "ConnectionName", "Tên kết nối:" },
            { "ConnectionNameRequired", "Vui lòng nhập tên kết nối." },
            { "DeleteConnectionConfirm", "Xóa hồ sơ kết nối đang chọn?" },
            { "CannotDeleteLastProfile", "Phải giữ lại ít nhất một hồ sơ kết nối." },
            { "StartWithWindows", "Khởi động KnightVPN cùng Windows" },
            { "StartMinimized", "Khởi động thu nhỏ xuống khay hệ thống" },
            { "StartupTaskError", "Không thể cập nhật thiết lập khởi động cùng Windows." },
            { "Diagnostics", "Chẩn đoán..." },
            { "DiagnosticsTitle", "Chẩn đoán KnightVPN" },
            { "Refresh", "Làm mới" },
            { "SaveLog", "Lưu log..." },
            { "Close", "Đóng" },
            { "About", "Giới thiệu..." },
            { "AboutTitle", "Giới thiệu KnightVPN Client" },
            { "AboutSubtitle", "VPN Client Windows tương thích Kerio :4090" },
            { "Version", "Phiên bản" },
            { "Architecture", "Kiến trúc" },
            { "ProfilesFile", "Tệp hồ sơ" },
            { "NotLoaded", "chưa nạp" },
            { "TrayDiagnostics", "Chẩn đoán..." },
            { "TrayAbout", "Giới thiệu..." },
            { "Server", "Máy chủ:" },
            { "Port", "Cổng:" },
            { "Username", "Tên đăng nhập:" },
            { "Password", "Mật khẩu:" },
            { "Fingerprint", "Fingerprint:" },
            { "HealthTarget", "Máy kiểm tra:" },
            { "DnsTestName", "Tên DNS kiểm tra:" },
            { "SavePassword", "Lưu mật khẩu" },
            { "PersistentConnection", "Kết nối thường trực" },
            { "AutoReconnect", "Tự động kết nối lại" },
            { "AutomaticRekey", "Tự động đổi khóa Kerio (32 MiB)" },
            { "AllowUntrustedProbe", "Cho phép chứng thư không tin cậy khi PROBE" },
            { "Probe", "Kiểm tra TLS / VERSION" },
            { "Connect", "Kết nối" },
            { "Disconnect", "Ngắt kết nối" },
            { "Settings", "Thiết lập..." },
            { "CopyLog", "Sao chép log" },
            { "Note", "Phase 15; VPN engine chạy Windows Service; nút Close thu nhỏ xuống khay; ';' dùng cho failover." },
            { "SettingsTitle", "Thiết lập KnightVPN Client" },
            { "PreferredLanguage", "Ngôn ngữ ưu tiên:" },
            { "EnableBalloon", "Bật thông báo balloon" },
            { "Ok", "OK" },
            { "Cancel", "Hủy" },
            { "AutomaticLanguage", "Tự động" },
            { "EnglishLanguage", "English" },
            { "VietnameseLanguage", "Tiếng Việt" },
            { "TrayOpen", "Mở KnightVPN" },
            { "TrayConnect", "Kết nối" },
            { "TrayDisconnect", "Ngắt kết nối" },
            { "TraySettings", "Thiết lập..." },
            { "TrayExit", "Thoát" },
            { "BalloonConnectedTitle", "KnightVPN đã kết nối" },
            { "BalloonConnectedText", "Đường hầm VPN đã kết nối và sẵn sàng." },
            { "BalloonDisconnectedTitle", "KnightVPN đã ngắt kết nối" },
            { "BalloonDisconnectedText", "Đường hầm VPN đã được ngắt." },
            { "BalloonReconnectTitle", "KnightVPN đang kết nối lại" },
            { "BalloonReconnectText", "Kết nối bị gián đoạn. KnightVPN sẽ tự động kết nối lại." },
            { "BalloonMinimizedTitle", "KnightVPN vẫn đang chạy" },
            { "BalloonMinimizedText", "Nhấp đúp biểu tượng khay hệ thống để mở KnightVPN." },
            { "PersistentNeedsPassword", "Kết nối thường trực yêu cầu bật Lưu mật khẩu và có certificate fingerprint hợp lệ." },
            { "SettingsSaved", "Đã lưu thiết lập." },
            { "ValidationUsername", "Vui lòng nhập tên đăng nhập Kerio VPN." },
            { "ValidationPassword", "Vui lòng nhập mật khẩu Kerio VPN." },
            { "ValidationFingerprint", "KnightVPN sẽ không gửi thông tin đăng nhập khi chưa ghim chứng thư.\r\n\r\nHãy bấm 'Kiểm tra TLS / VERSION' trước để lấy SHA-256 fingerprint của máy chủ." },
            { "ValidationFingerprintTitle", "Cần certificate fingerprint" },
            { "ValidationServer", "Vui lòng nhập một hoặc nhiều máy chủ Kerio VPN. Dùng dấu ';' để phân cách nhiều server." },
            { "ValidationPort", "Cổng phải nằm trong khoảng 1 đến 65535." },
            { "Connecting", "Đang kết nối..." },
            { "Disconnecting", "Đang ngắt kết nối..." },
            { "Reconnecting", "Đang kết nối lại..." },
            { "Connected", "Đã kết nối" }
        };

        public static string Normalize(string value)
        {
            if (string.Equals(value, English, StringComparison.OrdinalIgnoreCase)) return English;
            if (string.Equals(value, Vietnamese, StringComparison.OrdinalIgnoreCase)) return Vietnamese;
            return Automatic;
        }

        public static bool UseVietnamese(string preference)
        {
            preference = Normalize(preference);
            if (preference == Vietnamese) return true;
            if (preference == English) return false;
            return string.Equals(CultureInfo.CurrentUICulture.TwoLetterISOLanguageName, "vi", StringComparison.OrdinalIgnoreCase);
        }

        public static string Text(string preference, string key)
        {
            Dictionary<string, string> source = UseVietnamese(preference) ? VietnameseText : EnglishText;
            string value;
            if (source.TryGetValue(key, out value)) return value;
            if (EnglishText.TryGetValue(key, out value)) return value;
            return key;
        }

        public static string DisplayName(string preference, string languageValue)
        {
            languageValue = Normalize(languageValue);
            if (languageValue == English) return Text(preference, "EnglishLanguage");
            if (languageValue == Vietnamese) return Text(preference, "VietnameseLanguage");
            return Text(preference, "AutomaticLanguage");
        }
    }
}
