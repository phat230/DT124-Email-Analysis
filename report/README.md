# Hình và bảng trong báo cáo DT124

Các hình giữ nguyên nội dung và thứ tự trong bản Word. Mỗi bảng có một tệp CSV mã hóa UTF-8. Các giá trị đã làm tròn giống bản in. [Số liệu gốc theo từng seed](../results/final-benchmark-v2-2026-12-06/synthetic_cv_by_seed.csv) dùng dấu chấm thập phân.

## Hình minh họa

- [Hình 1. Luồng phân tích EML ngoại tuyến và các đầu ra của DT124](figures/01_pipeline.png)
- [Hình 2. Chọn ngưỡng bằng dữ liệu huấn luyện trước khi đánh giá trên phần giữ lại](figures/02_nested_cv.png)
- [Hình 3. Tỷ lệ xuất hiện của từng trường và dấu hiệu trong 517.401 thư Enron](figures/03_enron.png)
- [Hình 4. Thời gian huấn luyện ở ba lượt đo cũ. Trục tung dùng thang logarit](figures/04_fit_historical.png)
- [Hình 5. Thời gian học trên ba ma trận có cùng kích thước và cùng cách tính mức phạt](figures/05_fit_controlled.png)
- [Hình 6. Thay đổi của F1 và AP theo ba cách chia cùng một bộ thư](figures/06_f1_ap.png)
- [Hình 7. Đường precision–recall và ROC ở seed 17, tính từ dự đoán ngoài mẫu](figures/07_roc_pr.png)
- [Hình 8. Nhật ký xử lý ba thư mẫu bằng lệnh prepare và summarize](figures/08_demo_cli.png)
- [Hình 9. Các trường trong hai bản ghi còn lại sau bước lọc thư trùng](figures/09_demo_metadata.png)
- [Hình 10. Kết quả khi chọn “Thư cần xem lại” trên giao diện web của DT124](figures/10_demo_web.png)

## Bảng đối chiếu

| Mục trong báo cáo | Nội dung |
|---|---|
| 1.4 | [Số liệu của Agarwal và Vasek](tables/01_ket_qua_bai_bao.csv) |
| 1.5 | [Các giới hạn khi tái lập](tables/02_han_che_tai_lap.csv) |
| 1.6 | [Đối chiếu phương pháp của bài báo với DT124](tables/03_doi_chieu_dt124.csv) |
| 1.7 | [Khảo sát 11 công trình](tables/04_khao_sat_cong_trinh.csv) |
| 2.2 | [Câu hỏi nghiên cứu và giả thuyết](tables/05_cau_hoi_gia_thuyet.csv) |
| 3.1.2 | [Bản Enron và môi trường chạy](tables/06_du_lieu_enron.csv) |
| 3.1.4 | [Độ bao phủ của bộ đọc EML](tables/07_do_bao_phu.csv) |
| 3.2.1 | [Đầu vào và đầu ra của từng bước](tables/08_luong_xu_ly.csv) |
| 3.2.4 | [Bộ luật và hai mô hình](tables/09_mo_hinh.csv) |
| 3.3.2 | [Chỉ số đánh giá](tables/10_chi_so.csv) |
| 3.4.1 | [Thành phần mã nguồn](tables/11_ma_nguon.csv) |
| 3.4.3 | [Tệp lưu kết quả](tables/12_tep_doi_chieu.csv) |
| Bảng 4.1 | [Thời gian đo ở giữa kỳ](tables/13_4_1_giua_ky.csv) |
| Bảng 4.2 | [Ba cặp đo với cùng hàm mục tiêu](tables/14_4_2_toi_uu.csv) |
| Bảng 4.3 | [F1 theo ba lần chia nhóm](tables/15_4_3_f1.csv) |
| Bảng 4.4 | [Average precision theo ba lần chia nhóm](tables/16_4_4_ap.csv) |
| Bảng 4.5 | [Chênh lệch F1 và khoảng bootstrap](tables/17_4_5_bootstrap.csv) |
| Bảng 4.6 | [Ma trận nhầm lẫn tại seed 17](tables/18_4_6_phan_loai.csv) |
| 6.1 | [Giới hạn và cách diễn giải](tables/19_gioi_han.csv) |

## Chạy lại ví dụ ở mục 4.8

Từ thư mục gốc, chạy `python report/demo/chay_demo.py` để tạo lại ba tệp EML tự sinh, nhật ký và kết quả trong `report/demo/`. Hai thư có nội dung giống hệt nhau. Sau khi lọc trùng, đầu ra còn hai bản ghi như Hình 8 và Hình 9. Mở `start_web.cmd`, chọn **Thư cần xem lại** rồi bấm **Phân tích thư** để kiểm tra Hình 10.

## Tài liệu trích dẫn trong các bảng

Số thứ tự khớp với danh mục trong báo cáo. Mục 1–11 là các nghiên cứu được khảo sát, mục 12–15 trình bày phương pháp, mục 16–20 là dữ liệu và tiêu chuẩn kỹ thuật.

1. S. Agarwal và M. Vasek (2026). Examining newly registered phishing domains at scale. Journal of Cybersecurity, 12(1), tyag020. [10.1093/cybsec/tyag020](https://doi.org/10.1093/cybsec/tyag020)
2. T. Halvorson, M. F. Der, I. Foster, S. Savage, L. K. Saul và G. M. Voelker (2015). From .academy to .zone: An Analysis of the New TLD Land Rush. ACM Internet Measurement Conference, 381–394. [10.1145/2815675.2815696](https://doi.org/10.1145/2815675.2815696)
3. T. Vissers và cộng sự (2017). Exploring the Ecosystem of Malicious Domain Registrations in the .eu TLD. European Symposium on Research in Computer Security, 472–493. [10.1007/978-3-319-66332-6_21](https://doi.org/10.1007/978-3-319-66332-6_21)
4. K. L. Chiew, C. L. Tan, K. Wong, K. S. C. Yong và W. K. Tiong (2019). A new hybrid ensemble feature selection framework for machine learning-based phishing detection system. Information Sciences, 484, 153–166. [10.1016/j.ins.2019.01.064](https://doi.org/10.1016/j.ins.2019.01.064)
5. Y. Li, Z. Yang, X. Chen, H. Yuan và W. Liu (2019). A stacking model using URL and HTML features for phishing webpage detection. Future Generation Computer Systems, 94, 27–39. [10.1016/j.future.2018.11.004](https://doi.org/10.1016/j.future.2018.11.004)
6. I. Fette, N. Sadeh và A. Tomasic (2007). Learning to Detect Phishing Emails. Proceedings of the 16th International Conference on World Wide Web, 649–656. [10.1145/1242572.1242660](https://doi.org/10.1145/1242572.1242660)
7. H. Gascon, S. Ullrich, B. Stritter và K. Rieck (2018). Reading Between the Lines: Content-Agnostic Detection of Spear-Phishing Emails. Research in Attacks, Intrusions, and Defenses, 69–91. [10.1007/978-3-030-00470-5_4](https://doi.org/10.1007/978-3-030-00470-5_4)
8. J. Lee, F. Tang, P. Ye, F. Abbasi, P. Hay và D. M. Divakaran (2021). D-Fence: A Flexible, Efficient, and Comprehensive Phishing Email Detection System. IEEE European Symposium on Security and Privacy, 578–597. [10.1109/EuroSP51992.2021.00045](https://doi.org/10.1109/EuroSP51992.2021.00045)
9. H. Zhang và cộng sự (2025). A combined feature selection approach for malicious email detection based on a comprehensive email dataset. Cybersecurity, 8, bài 14. [10.1186/s42400-024-00309-6](https://doi.org/10.1186/s42400-024-00309-6)
10. L. Pajola, E. Caripoti, S. Banzer, S. Pizzi, M. Conti và G. Apruzzese (2025). E-PhishGEN: Unlocking Novel Research in Phishing Email Detection. ACM Workshop on Artificial Intelligence and Security, 64–76. [10.1145/3733799.3762967](https://doi.org/10.1145/3733799.3762967)
11. P. Bountakas và C. Xenakis (2023). HELPHED: Hybrid Ensemble Learning PHishing Email Detection. Journal of Network and Computer Applications, 210, 103545. [10.1016/j.jnca.2022.103545](https://doi.org/10.1016/j.jnca.2022.103545)
12. D. R. Roberts và cộng sự (2017). Cross-validation strategies for data with temporal, spatial, hierarchical, or phylogenetic structure. Ecography, 40(8), 913–929. [10.1111/ecog.02881](https://doi.org/10.1111/ecog.02881)
13. T. Saito và M. Rehmsmeier (2015). The Precision-Recall Plot Is More Informative than the ROC Plot When Evaluating Binary Classifiers on Imbalanced Datasets. PLOS ONE, 10(3), e0118432. [10.1371/journal.pone.0118432](https://doi.org/10.1371/journal.pone.0118432)
14. S. Varma và R. Simon (2006). Bias in error estimation when using cross-validation for model selection. BMC Bioinformatics, 7, bài 91. [10.1186/1471-2105-7-91](https://doi.org/10.1186/1471-2105-7-91)
15. D. C. Liu và J. Nocedal (1989). On the limited memory BFGS method for large scale optimization. Mathematical Programming, 45, 503–528. [10.1007/BF01589116](https://doi.org/10.1007/BF01589116)
16. W. W. Cohen. Enron Email Dataset. Carnegie Mellon University. Bản phát hành ngày 07/05/2015, truy cập ngày 06/12/2026. [CMU](https://www.cs.cmu.edu/~enron/)
17. M. Kucherawy (2019). Message Header Field for Indicating Message Authentication Status. RFC 8601, IETF. [RFC Editor](https://www.rfc-editor.org/rfc/rfc8601.html)
18. S. Kitterman (2014). Sender Policy Framework (SPF) for Authorizing Use of Domains in Email, Version 1. RFC 7208, IETF. [RFC Editor](https://www.rfc-editor.org/rfc/rfc7208.html)
19. D. Crocker, T. Hansen và M. Kucherawy (2011). DomainKeys Identified Mail (DKIM) Signatures. RFC 6376, IETF. [RFC Editor](https://www.rfc-editor.org/rfc/rfc6376.html)
20. N. Freed và N. Borenstein (1996). Multipurpose Internet Mail Extensions (MIME) Part One: Format of Internet Message Bodies. RFC 2045, IETF. [RFC Editor](https://www.rfc-editor.org/rfc/rfc2045.html)
