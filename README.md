# DT124 – Phân tích email ngoại tuyến từ tệp EML

Đồ án môn An toàn và bảo mật hệ thống thông tin, năm 2026.

DT124 đọc phần đầu thư, kết quả SPF, DKIM và DMARC được ghi trong thư, đặc điểm URL và thông tin mô tả tệp đính kèm. Giao diện cho phép xem cùng một thư qua bộ luật, mô hình hồi quy logistic giữa kỳ (v1) và phiên bản cải tiến (v2).

## Chạy thử trong một phút

Cần **Python 3.11 trở lên**. Máy dùng cho báo cáo chạy [Python 3.13.2 trên Windows 11](environment.lock). Web, bộ đọc thư, thí nghiệm và kiểm thử chỉ dùng thư viện chuẩn. Ba thư mẫu, hai bộ trọng số và dữ liệu mô phỏng đã có sẵn.

Trên Windows, nhấp đúp [start_web.cmd](start_web.cmd). Hoặc mở terminal tại thư mục gốc và chạy lệnh sau.

```sh
python scripts/serve_web.py --open
```

Nếu trình duyệt chưa mở, truy cập [127.0.0.1:8765](http://127.0.0.1:8765/). Nếu cổng bận, thêm `--port 8766` vào lệnh. Giữ cửa sổ terminal mở trong lúc dùng và nhấn `Ctrl+C` để dừng. Trên Linux hoặc macOS có thể dùng `python3`.

1. Chọn **Thư thông thường** rồi bấm **Phân tích thư**. Cả hai mô hình đều cho điểm dưới 0,5.
2. Chọn **Thư cần xem lại**. Bốn dấu hiệu đến từ SPF, DKIM, miền trả lời và cấu trúc URL. Điểm của v1 là 0,902 và v2 là 0,870.
3. Chọn **Bản sao của thư thường** để kiểm tra mã SHA-256 và điểm có trùng với thư đầu tiên hay không.

![Kết quả khi chọn thư cần xem lại](report/figures/10_demo_web.png)

Web chỉ lắng nghe trên máy cục bộ. Mỗi lần phân tích nhận một tệp EML tối đa 5 MiB. Chương trình không truy cập liên kết, tra DNS, mở nội dung đính kèm hay gửi thư tới dịch vụ bên ngoài. Kết quả xác thực được đọc từ header và kiểm tra cú pháp trong phạm vi hỗ trợ. Điểm mô hình chưa được hiệu chuẩn thành xác suất lừa đảo.

## Đối chiếu với báo cáo

- [Danh mục 10 hình và 19 bảng](report/README.md) theo thứ tự xuất hiện trong báo cáo.
- [Kết quả và phân tích lỗi](docs/EXPERIMENT_RESULTS.md) cùng [số liệu từng lượt chạy](results/final-benchmark-v2-2026-12-06/synthetic_cv_by_seed.csv).
- [So sánh v1, v2 và bộ luật](docs/MODEL_IMPROVEMENTS.md) cùng [phạm vi đối chiếu với bài báo chính](docs/PAPER_REVIEW.md).
- [Nguồn và mã kiểm tra Enron](docs/ENRON_DATA_MANIFEST.json) cùng [hướng dẫn gán nhãn](docs/LABELING_GUIDE.md).

### Dữ liệu và kết quả

| Dữ liệu | Mục đích | Kết quả đã lưu |
|---|---|---|
| Enron, bản 07/05/2015 | Đo khả năng đọc thư | 517.401/517.401 thư có bản ghi, 77.937 thư có URL |
| 900 thư mô phỏng trong 300 nhóm | So sánh phân loại qua ba lần chia nhóm | F1 trung bình ở ngưỡng 0,5 là 0,3025 với v1 và 0,4370 với v2 |
| Ba ma trận mô phỏng 5.000 × 33 | So sánh hai thuật toán trên cùng hàm mục tiêu | Thời gian huấn luyện của phương pháp hạ gradient gấp trung bình 22,02 lần L-BFGS |

Bản Enron này thiếu nhãn phishing. Các chỉ số phân loại chỉ áp dụng cho bộ mô phỏng. Ở seed 17, v2 phát hiện thêm 64 thư dương và báo nhầm thêm 131 thư so với v1. Thời gian huấn luyện thay đổi theo máy.

## Chạy kiểm thử và tái lập

Các lệnh dưới đây chạy từ thư mục gốc trong PowerShell. Trên Linux hoặc macOS, dùng `export PYTHONPATH=src` thay cho dòng đầu.

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
python report/demo/chay_demo.py
```

Ví dụ đọc ba tệp, phát hiện một bản sao và giữ lại hai bản ghi. Xem kết quả trong `report/demo/output/`. Để chạy lại thí nghiệm cuối kỳ với seed 17, 41 và 73, chọn một thư mục đầu ra **chưa tồn tại** cho mỗi lần chạy.

```powershell
$env:PYTHONPATH = "src"
python scripts/run_final_experiments.py --output results/repeat-01
```

So sánh `results/repeat-01/synthetic_cv_by_seed.csv` với [kết quả gốc](results/final-benchmark-v2-2026-12-06/). Các tệp trong `synthetic_cv/` ghi cách chia nhóm, dự đoán, hệ số, lỗi và thời gian từng lượt. Để vẽ lại hai biểu đồ bổ sung của lần chạy mới, cài `matplotlib>=3.7` và chạy `python scripts/plot_final_benchmarks.py results/repeat-01`.

Hai lệnh sau lần lượt huấn luyện lại trọng số của web trên toàn bộ 900 thư mô phỏng và tạo gói chạy riêng `report/DT124_Web_Demo.zip`. Có thể bỏ qua nếu chỉ muốn xem giao diện.

```powershell
python scripts/prepare_web_data.py
python scripts/package_web_demo.py
```

## Xử lý Enron trên máy cá nhân

Dự án giữ [thông tin lần chạy](data/processed/manifest.json) và [số liệu tổng hợp](data/processed/summary.json). Thư gốc, bảng đặc trưng theo từng thư và nhãn cá nhân được lưu riêng. Khi cần đo lại độ bao phủ, tải bản công khai từ [Carnegie Mellon University](https://www.cs.cmu.edu/~enron/). Chỉ bước tải dữ liệu cần kết nối mạng.

```powershell
$env:PYTHONPATH = "src"
python -m dt124 download
python -m dt124 prepare --input data/raw/enron_mail_20150507.tar.gz --output data/processed-local
python -m dt124 summarize --features data/processed-local/features.jsonl --output data/processed-local/summary.json
```

Để chạy thử 1.000 thư, thêm `--max-messages 1000` vào cuối lệnh `prepare`. Giữ thư mục `data/processed/` làm mốc đối chiếu cho bản web. Chỉ xử lý dữ liệu công khai hoặc dữ liệu được cho phép, trong môi trường do người thực hiện quản lý.

## Các thư mục chính

| Thư mục | Nội dung |
|---|---|
| [src/dt124](src/dt124/) | Bộ đọc EML, xử lý dữ liệu, đặc trưng, mô hình và các lệnh |
| [scripts](scripts/) | Tải và chuẩn bị dữ liệu, chạy thí nghiệm, phục vụ web |
| [tests](tests/) | Kiểm thử tự động |
| [web](web/) | Giao diện, bộ trọng số, số liệu và thư mẫu |
| [data](data/) | Tệp nhãn mẫu và thống kê Enron |
| [results](results/) | Các lần đo giữa kỳ và cuối kỳ, dữ liệu mô phỏng, cấu hình và nhật ký |
| [report](report/) | Sơ đồ, biểu đồ, ảnh giao diện, bảng CSV và ví dụ EML |
| [docs](docs/) | Phương pháp, nguồn dữ liệu, giới hạn và kết quả |
