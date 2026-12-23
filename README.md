# IoTGuard

IoTGuard là ứng dụng desktop giúp theo dõi thiết bị IoT, phân tích lưu lượng mạng và phát hiện hoạt động bất thường. Dữ liệu được lưu trên máy bằng SQLite.

## Tính năng

- Đọc tệp PCAP, PCAPNG, nhật ký Zeek và CSV.
- Xem danh sách thiết bị, lưu lượng và các truy vấn DNS bị lỗi.
- Kiểm tra cảnh báo, ghi chú và xuất báo cáo PDF, CSV hoặc JSON.

## Chạy trên Windows

Cài Node.js kèm npm, Visual Studio Build Tools với bộ công cụ C++ và Windows SDK, cùng WebView2.

Mở PowerShell tại thư mục dự án. Lần đầu, chạy lệnh sau để cài Rust, pnpm và các thư viện cần thiết.

```powershell
.\scripts\bootstrap.ps1
```

Để mở ứng dụng, chạy hai lệnh sau trong PowerShell.

```powershell
. .\scripts\env.ps1
pnpm.cmd tauri dev
```

Chọn **Khám phá dữ liệu mẫu** (Explore demo data) để dùng thử. Nếu muốn đọc tệp PCAP hoặc PCAPNG, hãy cài Wireshark kèm TShark. Để bắt gói trực tiếp, bạn cần thêm Npcap.
Haha, Camera
