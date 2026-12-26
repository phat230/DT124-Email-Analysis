"""Package the offline presentation with its prepared data and trained weights."""

from argparse import ArgumentParser
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
ASSETS = (
    "start_web.cmd",
    "scripts/serve_web.py",
    "web/index.html",
    "web/styles.css",
    "web/app.js",
    "web/data/models.json",
    "web/data/overview.json",
    "web/data/demo-data.zip",
    "web/data/samples/normal.eml",
    "web/data/samples/review.eml",
    "web/data/samples/duplicate.eml",
)
GUIDE = """DT124 – Web demo ngoại tuyến

1. Giải nén cả thư mục DT124_Web_Demo.
2. Trên Windows có Python 3.11 trở lên, nhấp đúp start_web.cmd.
   Hoặc mở terminal ở thư mục đó và chạy:
   python scripts/serve_web.py --open
3. Mở http://127.0.0.1:8765/ khi terminal còn chạy.
   Nếu cổng bận, thêm --port 8766.
4. Chọn một EML mẫu, xem hai điểm v1/v2 rồi mở mục Kết quả để trình bày.
   Ctrl+C trong terminal để dừng.

Dữ liệu mẫu và trọng số đã đi kèm. Web dùng hai mô hình huấn luyện trên
cùng 900 EML mô phỏng. Phần kết quả ba lần chia theo nhóm và bảng tốc độ
được lấy từ các lần chạy đã ghi trong dự án. Enron chỉ góp số liệu tổng
hợp. Gói này không chứa email Enron gốc.
"""


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "report" / "DT124_Web_Demo.zip")
    args = parser.parse_args()
    paths = [ROOT / name for name in ASSETS] + sorted((ROOT / "src" / "dt124").glob("*.py"))
    absent = [path.relative_to(ROOT).as_posix() for path in paths if not path.is_file()]
    if absent:
        parser.error("Missing web artifacts: " + ", ".join(absent))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    prefix = "DT124_Web_Demo/"
    with ZipFile(args.output, "w", ZIP_DEFLATED, compresslevel=7) as archive:
        archive.writestr(prefix + "HUONG_DAN.txt", GUIDE.encode("utf-8-sig"))
        for path in paths:
            archive.write(path, prefix + path.relative_to(ROOT).as_posix())
    print(args.output.resolve())


if __name__ == "__main__":
    main()
