# Chương 10 · Cơ chế an toàn thông tin

**Khoa Công nghệ Thông tin 2**<br>
Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh<br>
**Học phần** INT1405 Hệ thống Phân tán<br>
**Sinh viên** Nguyễn Ngọc Duy · **Mã SV** N23DCCN015<br>
**Email trường** n23dccn015@student.ptithcm.edu.vn

## Lab 10 · Multicast nhóm với cây khóa LKH và ABAC

Quản lý nhóm tám client bằng cây LKH nhị phân. Thay khóa khi thành viên gia nhập hoặc rời nhóm, mã hóa thông điệp bằng AES-256-GCM với khóa gốc. Kiểm tra chủ thể, hành động và thời gian bằng ABAC. Ghi nhận số khối thay khóa và kiểm chứng quyền đọc tin cũ, tin mới.

[Mã nguồn](Lab10/code/) · [Nhật ký chạy](Lab10/console_trace.txt) · [Bài tập và lời giải](B%C3%A0i%20T%E1%BA%ADp.docx) · [Báo cáo thiết kế](B%C3%A1o%20C%C3%A1o.docx)

<details>
<summary>Đề bài gốc và tiêu chí chấm · Nhóm 2, dòng 9 trong bảng giao bài</summary>

**Secure Group Multicast & ABAC Policy Simulator**<br>
Python, Java, or Go (Sockets + AES-GCM)

Key Controller managing LKH binary tree across 8 multicast clients (O(log N) Join/Leave), AES-256-GCM, and ABAC engine.

Key Server & client code, forward/backward secrecy verification trace, design report.

- LKH Binary Tree & Rekeying Logic (35%): Implements O(log N) Join (Forward Secrecy) and Leave (Backward Secrecy) rekeying.
- AES Multicast Encryption & Decryption (30%): Encrypts multicast payloads using AES-256-GCM with active root group key.
- ABAC Policy Engine Evaluation (25%): Enforces Subject, Action, and Time attributes before dispatching messages.
- Code Structure & Design Report (10%): Clean socket/tree implementation and verification checklist report.

</details>

Nội dung thực hành theo tài liệu Lecture 10, trang 41–45 của tệp PDF.

## Cài đặt và chạy

1. Cài Python 3.10 trở lên và kiểm tra bằng `python --version`. Nếu thiếu thư viện, `run.bat` sẽ cài các gói trong [requirements.txt](Lab10/code/requirements.txt) bằng pip.
2. Mở PowerShell tại thư mục `lect10-htpt` và chạy `.\Lab10\run.bat`. Bạn cũng có thể nhấp đúp vào [run.bat](Lab10/run.bat) trong File Explorer.
3. Đọc kết quả trong cửa sổ lệnh. Khi kịch bản hoàn tất, nhấn phím bất kỳ để đóng cửa sổ.

Để chạy trực tiếp từ `lect10-htpt`, dùng hai lệnh sau.

```powershell
python -m pip install -r .\Lab10\code\requirements.txt
python -X utf8 -u .\Lab10\code\main.py
```

## Kết quả chạy

Bảy client kết nối ban đầu. Khi CLIENT_8 gia nhập, server đổi khóa ở 3 mức và tạo 3 khối mã hóa. CLIENT_8 đọc được tin mới nhưng bị từ chối khi thử đọc tin cũ. Khi CLIENT_7 rời nhóm, server tạo 5 khối thay khóa. CLIENT_7 không giải mã được tin sau khi rời nhóm.

Chỉ Publisher được gửi từ 08:00 đến 18:00 theo đồng hồ mô phỏng. Server từ chối Viewer và từ chối Publisher lúc 19:00. Số khối khóa phân biệt tăng theo O(log N). Server mô phỏng multicast bằng các kết nối TCP riêng nên số lượt chuyển tiếp tăng theo O(N).

## Ảnh chụp màn hình

![Gửi tin và gia nhập nhóm](screenshots/demo-1.png)

![Thay khóa và rời nhóm](screenshots/demo-2.png)

![Từ chối giải mã và kiểm tra ABAC](screenshots/demo-3.png)
