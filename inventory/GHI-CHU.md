# Danh mục nguồn log

**Toàn bộ IP trong `thiet-bi.csv` là placeholder dạng 10.0.x.x — CHƯA PHẢI IP THẬT.**
Điền IP thật, vùng mạng thật và cách thu thật ở GĐ0 sau khi khảo sát hạ tầng.
Cột `nguong_im_lang_phut` là giá trị khởi điểm; ngưỡng chính thức lấy từ baseline
đo ở GĐ0 (thiết bị chỉ ghi log khi có sự kiện cần ngưỡng dài + ping/SNMP poll).
`nguong_im_lang_phut=0` nghĩa là không áp luật im lặng (vd máy XP/2003 thu phía mạng).
Cột `trang_thai`: chua-thu → dang-thu → da-thu; nghiệm thu yêu cầu ≥95% nguồn `da-thu`.
