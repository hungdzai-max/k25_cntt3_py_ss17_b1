import re

# Khởi tạo các danh sách toàn cục
raw_logs = []
processed_logs = []


def clean_log_data():
    """Chức năng 1: Nhập và làm sạch dữ liệu Log thô.

    Sử dụng maketrans và translate để loại bỏ ký tự đặc biệt (!@#$). Tách các
    log bằng dấu chấm phẩy và lưu vào raw_logs.
    """
    global raw_logs
    print("\n--- NẠP DỮ LIỆU LOG ---")
    user_input = input("Nhập chuỗi log thô (cách nhau bởi dấu ;): ")

    if not user_input.strip():
        print("Dữ liệu nhập vào trống.")
        return

    # Phân tích thiết kế: maketrans tạo bảng ánh xạ (mapping table) trong bộ nhớ.
    # Hàm translate dùng bảng này để xóa/thay thế ký tự ở mức C-level,
    # giúp tốc độ xử lý nhanh hơn nhiều so với việc dùng vòng lặp for để kiểm tra từng ký tự.
    garbage_chars = "!@#$"
    # Đối số thứ 3 trong maketrans chỉ định các ký tự sẽ bị xóa bỏ hoàn toàn
    delete_table = str.maketrans("", "", garbage_chars)

    # Làm sạch toàn bộ chuỗi nhập vào
    cleaned_string = user_input.translate(delete_table)

    # Tách chuỗi thành danh sách các log, bỏ khoảng trắng thừa ở hai đầu
    raw_logs = [log.strip() for log in cleaned_string.split(";") if log.strip()]

    print(f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống.")


def filter_high_alerts():
    """Chức năng 2: Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL).

    Sử dụng List Comprehension để lọc log không phân biệt hoa thường.
    """
    global raw_logs, processed_logs
    print("\n--- LỌC CẢNH BÁO ---")

    # Bẫy 1: Kiểm tra dữ liệu rỗng
    if not raw_logs:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1.")
        return

    # Sử dụng List Comprehension để lọc dữ liệu
    processed_logs = [
        log
        for log in raw_logs
        if "error" in log.lower() or "critical" in log.lower()
    ]

    # Hiển thị kết quả
    total_alerts = len(processed_logs)
    if total_alerts > 0:
        print(f"Tìm thấy {total_alerts} cảnh báo nguy hiểm:")
        for log in processed_logs:
            print(f"- {log}")
    else:
        print("Không tìm thấy cảnh báo mức độ ERROR hoặc CRITICAL nào.")


def mask_ip_addresses():
    """Chức năng 3: Mã hóa địa chỉ IP (Masking).

    Biến đổi định dạng X.X.X.X thành X.X.*.* cho các log trong processed_logs.
    """
    global processed_logs
    print("\n--- MÃ HÓA IP ---")

    # Bẫy 1: Kiểm tra dữ liệu rỗng
    if not processed_logs:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1.")
        return

    masked_output = []

    for log in processed_logs:
        words = log.split()
        new_words = []

        for word in words:
            # Nhận diện địa chỉ IP đơn giản (chứa 3 dấu chấm và có các chữ số)
            # regex này giúp bắt chính xác IP kể cả khi dính ký tự khác, tránh lỗi split nhầm chuỗi thường
            if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", word):
                ip_parts = word.split(".")
                # Thay thế 2 dải số cuối bằng dấu *
                ip_parts[2] = "*"
                ip_parts[3] = "*"
                # Gộp lại thành chuỗi IP đã mã hóa
                masked_word = ".".join(ip_parts)
                new_words.append(masked_word)
            else:
                # Bẫy 2: Nếu không phải IP, giữ nguyên từ đó (không làm sập chương trình)
                new_words.append(word)

        # Đóng gói lại thành dòng log hoàn chỉnh
        masked_output.append(" ".join(new_words))

    # In kết quả báo cáo log an toàn
    print("Báo cáo log an toàn:")
    for index, log in enumerate(masked_output, 1):
        print(f"{index}. {log}")

    return masked_output


def main():
    """Hàm điều khiển luồng chính của hệ thống giao diện dòng lệnh."""
    while True:
        print("\n============= SECURITY LOG ANALYZER =============")
        print("1. Nhập và làm sạch dữ liệu Log thô")
        print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
        print("3. Mã hóa địa chỉ IP (Masking)")
        print("4. Đóng hệ thống")
        print("=================================================")

        choice = input("Chọn chức năng (1-4): ").strip()

        if choice == "1":
            clean_log_data()
        elif choice == "2":
            filter_high_alerts()
        elif choice == "3":
            mask_ip_addresses()
        elif choice == "4":
            print("Đang đóng hệ thống... Tạm biệt!")
            break
        else:
            print("Lựa chọn không hợp lệ. Vui lòng chọn từ 1 đến 4.")


if __name__ == "__main__":
    main()
