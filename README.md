# Chương 10 · Cơ chế an toàn thông tin

**Khoa Công nghệ Thông tin 2**<br>
Học viện Công nghệ Bưu chính Viễn thông - Thành phố Hồ Chí Minh<br>
**Học phần** INT1405 Hệ thống Phân tán<br>
**Sinh viên** Nguyễn Ngọc Duy · **Mã SV** N23DCCN015<br>
**Email trường** n23dccn015@student.ptithcm.edu.vn

## Lab 10 · Multicast nhóm với cây khóa LKH và ABAC

Quản lý nhóm tám client bằng cây LKH nhị phân. Thay khóa khi thành viên gia nhập hoặc rời nhóm, mã hóa thông điệp bằng AES-256-GCM với khóa gốc. Kiểm tra chủ thể, hành động và thời gian bằng ABAC. Ghi nhận số khối thay khóa và kiểm chứng quyền đọc tin cũ, tin mới.

[Mã nguồn](Lab10/code/) · [Nhật ký chạy](Lab10/console_trace.txt) · [Bài tập và lời giải](B%C3%A0i%20T%E1%BA%ADp.pdf) · [Báo cáo thiết kế](B%C3%A1o%20C%C3%A1o.pdf)

## Cài đặt và chạy

1. Cài Python 3.10 trở lên và kiểm tra bằng `python --version`. Nếu thiếu thư viện, `run.bat` sẽ cài các gói trong [requirements.txt](Lab10/code/requirements.txt) bằng pip.
2. Mở PowerShell tại thư mục `lect10-htpt` và chạy `.\Lab10\run.bat`. Bạn cũng có thể nhấp đúp vào [run.bat](Lab10/run.bat) trong File Explorer.
3. Khi kịch bản kết thúc, nhấn phím bất kỳ để đóng cửa sổ.

### Giải thích lệnh chạy

`run.bat` kiểm tra `cryptography` rồi gọi `code\main.py`. Chương trình chạy server quản lý cây khóa LKH và kết nối bảy client ban đầu. Các bước `DEMO 1` đến `DEMO 6` chạy liên tiếp để so sánh quyền đọc trước và sau khi đổi thành viên.

### Chạy trực tiếp bằng Python

```powershell
python -m pip install -r .\Lab10\code\requirements.txt
python -X utf8 -u .\Lab10\code\main.py
```

`python -m pip install -r` cài các thư viện liệt kê trong `requirements.txt`. Cờ `-X utf8` bật chế độ UTF-8 và `-u` hiển thị log ngay khi chương trình ghi ra.

## Tình huống demo

| Bước | Tình huống | Dấu hiệu trong log |
| --- | --- | --- |
| 1 | Publisher gửi tin khi nhóm có 7 thành viên | Các client nhận được `AES-GCM DECRYPT OK`. |
| 2 | CLIENT_8 gia nhập | Server tạo 3 khối thay khóa. CLIENT_8 thử đọc tin cũ và nhận `AES-GCM tag rejected`. |
| 3 | Publisher gửi tin mới | Cả 8 client đọc được nội dung. |
| 4 | CLIENT_7 rời nhóm | Server tạo 5 khối thay khóa. CLIENT_7 thử đọc tin mới và nhận `AES-GCM tag rejected`. |
| 5 | Viewer yêu cầu gửi tin | ABAC trả `DENIED` vì sai vai trò. |
| 6 | Publisher yêu cầu gửi lúc 19:00 | ABAC trả `DENIED` vì ngoài khung giờ 08:00–18:00. |

## Kết quả chạy

Log xác nhận thay khóa ở 3 mức của cây LKH và kết thúc bằng `All required demonstrations completed successfully`. Số khối khóa phân biệt tăng theo O(log N). Server mô phỏng multicast bằng các kết nối TCP riêng nên số lượt chuyển tiếp tăng theo O(N).

## Ảnh chụp màn hình

![Gửi tin và gia nhập nhóm](screenshots/demo-1.png)

![Thay khóa và rời nhóm](screenshots/demo-2.png)

![Từ chối giải mã và kiểm tra ABAC](screenshots/demo-3.png)
