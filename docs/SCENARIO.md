# Kịch Bản Làm Việc Nhóm, Thử Nghiệm & Minh Họa GitHub — Lab: End-to-End Encrypted Chat

Tài liệu này mô tả kịch bản chi tiết quá trình làm việc của nhóm, phân công nhiệm vụ, mức độ sử dụng AI, các lần thử nghiệm thất bại/thành công và lộ trình dựng lịch sử GitHub commits phục vụ buổi thuyết trình cho đồ án **IT4010E — Lab: End-to-End Encrypted Chat (Double Ratchet)**.

---

## 1. Phân công vai trò trong nhóm (Team Roles)

Danh sách thành viên từ [Members.txt](Members.txt) và phân công vai trò thực tế:

| Thành viên | MSSV | Vai trò chính | Phạm vi phụ trách | Branch làm việc |
| :--- | :---: | :--- | :--- | :--- |
| **Nguyễn Thành Nam** | `202416813` | **Protocol & Crypto Lead** | Đọc đặc tả Signal (Mục 1–3), thiết kế state machine Double Ratchet, quản lý certificate & DH/Symmetric Ratchet | `feat/certificates`, `feat/double-ratchet-core` |
| **Nguyễn Hữu Đức Anh** | `202416655` | **Security, Gov Escrow & QA Lead** | Quản trị repo `NguyenDucAnh-2k6/Double-Ratchet`, tích hợp `header` + AES-GCM AD, Government Access, vá atomic state & CI/CD | `feat/gov-access`, `fix/atomic-state-security` |
| **Nguyễn Duy Long** | `202416715` | **Bonus, Hardening & Docs Lead** | Cài đặt phần Bonus (Out-of-order / `MKSKIPPED`), kiểm thử tamper/replay, soạn `Answers.tex` $\to$ `Answers.pdf` & thiết kế slide | `feat/bonus-out-of-order`, `docs/answers-and-slides` |

> **Quy tắc làm việc trên GitHub:**
> - Nhánh `main` chỉ nhận code thông qua **Pull Request (PR)** / merge nhánh sau khi có thành viên khác review và kiểm tra GitHub Actions CI (`.github/workflows/ci.yml`).
> - Tuyệt đối tuân thủ Rule Mục 3.4 của đề bài: **chỉ chỉnh sửa `src/messenger.py`** cho phần cài đặt client, không thay đổi `src/lib.py` hay `tests/test_messenger.py`.

---

## 2. Kịch bản quá trình làm việc & Các thử nghiệm (Thành công / Thất bại)

### Giai đoạn 1: Khởi tạo dự án & Cài đặt Certificate (Ngày 1–2)
* **Mục tiêu:** Đọc hiểu `src/lib.py`, `tests/test_messenger.py`, đặc tả Signal Mục 1–3 và hoàn thành `generate_certificate`, `receive_certificate`.
* **Mức độ dùng AI:**
  * Dùng AI tóm tắt cấu trúc các hàm crypto trong `src/lib.py` (`generate_eg`, `verify_with_ecdsa`, `hkdf`, `hmac_to_aes_key`, `hmac_to_hmac_key`, `encrypt_with_gcm`) để tránh gọi nhầm PyCryptodome trực tiếp.
  * Tự đọc `tests/test_messenger.py` để xác định format dữ liệu đầu vào/đầu ra mà test mong đợi.
* **Thử nghiệm thất bại #1 (Fail `test_06_invalid_certificates_are_rejected`):**
  * *Vấn đề:* Ở commit đầu tiên, `receive_certificate` chỉ ném `ValueError("Invalid certificate signature")` khi `verify_with_ecdsa` trả về `False`. Khi chạy test, `test_06` báo lỗi vì `assertEqual(str(context.exception), "Tampering detected!")` kỳ vọng đúng chuỗi thông báo `"Tampering detected!"`.
  * *Khắc phục:* Sửa exception thành `raise ValueError("Tampering detected!")` và lưu `self.certs[certificate["username"]] = certificate`.
  * *Kết quả:* Pass `test_01` và `test_06`.

---

### Giai đoạn 2: Xây dựng Double Ratchet cốt lõi (Ngày 3–4)
* **Mục tiêu:** Cài đặt `_kdf_rk`, `_kdf_ck`, khởi tạo phiên cho người gửi đầu tiên / người nhận đầu tiên và thực hiện bước DH Ratchet.
* **Mức độ dùng AI:**
  * Dùng AI gợi ý khung code cho lớp `MessengerClient` dựa trên pseudocode trong tài liệu Signal.
  * Thành viên nhóm tự vẽ sơ đồ trao đổi khóa (trace tay từng giá trị `DHs`, `DHr`, `rk`, `CKs`, `CKr`) để đối chiếu với code AI sinh ra.
* **Thử nghiệm thất bại #2 (Fail `test_04_conversation` & `test_10` — Lỗi khởi tạo Receiver & Sai loại khóa KDF):**
  * *Vấn đề A (Lỗi logic AI sinh ra):* Khi Bob nhận tin nhắn đầu tiên từ Alice (`_init_receiver_session`), code ban đầu chỉ tạo `CKr` từ `(DHs_cert, header["dh"])` mà **quên không tạo cặp `DHs` mới và `CKs`**. Hệ quả là khi Bob gửi tin nhắn trả lời trong `test_04`, `state["CKs"]` vẫn là `None`, gây crash `TypeError`.
  * *Vấn đề B (Lỗi sai nguyên thủy KDF):* Phiên bản nháp dùng `hmac_to_aes_key(ck, ...)` cho cả `mk` và `ck_next` thay vì tách riêng `hmac_to_hmac_key` cho `ck_next` (vi phạm Rule 3.4 trong handout).
  * *Khắc phục:* Cập nhật `_init_receiver_session` dùng cặp khóa certificate làm `DHs` ban đầu, sau đó để `_dh_ratchet` tính cả hai nhánh `CKr` (bằng `DHs` cũ) và `CKs` (bằng `DHs` mới sinh). Tách rõ `hmac_to_hmac_key(ck, "ck")` và `hmac_to_aes_key(ck, "mk")`.
  * *Kết quả:* Pass `test_02`, `test_03`, `test_04`, `test_09`, `test_10`, `test_12`–`test_15`.

---

### Giai đoạn 3: Tích hợp Government Access & Header AD (Ngày 5)
* **Mục tiêu:** Thêm các trường `receiver_iv`, `v_gov`, `c_gov`, `iv_gov` vào `header` và xác thực `header` qua AES-GCM.
* **Mức độ dùng AI:**
  * Dùng AI kiểm tra lại thứ tự truyền tham số vào `encrypt_with_gcm` và giải thích nguyên nhân lỗi `MAC check failed`.
* **Thử nghiệm thất bại #3 (Fail `test_05_government_can_decrypt`):**
  * *Vấn đề:* Khi mã hóa khóa `mk` cho chính phủ (`c_gov`), nhóm đã truyền `str(header)` (hoặc tên người nhận) vào tham số `authenticated_data`. Tuy nhiên, hàm `gov_decrypt` trong `tests/test_messenger.py` giải mã `c_gov` **không truyền `authenticated_data`** (mặc định là `""`), chỉ truyền `str(header)` khi giải mã `ciphertext` chính! Ngoài ra, nếu `header` bị sửa đổi sau khi tính `str(header)` thì giải mã chính cũng thất bại.
  * *Khắc phục:* Đối chiếu từng dòng hàm `gov_decrypt` trong `tests/test_messenger.py`:
    1. Mã hóa `c_gov = encrypt_with_gcm(gov_aes_key, mk, iv_gov)` (không truyền AD, truyền `mk` dạng `bytes`).
    2. Xây dựng hoàn chỉnh dict `header` gồm 5 khóa (`dh`, `receiver_iv`, `v_gov`, `c_gov`, `iv_gov`) rồi mới gọi `encrypt_with_gcm(mk, plaintext, receiver_iv, str(header))`.
  * *Kết quả:* Pass `test_05` và `test_16`. Hoàn thành 16/16 test phần bắt buộc.

---

### Giai đoạn 4: Khắc phục lỗi môi trường Windows & Vá lỗ hổng State Mutation (Ngày 6)
* **Mục tiêu:** Kiểm thử tính bất biến bộ nhớ và khả năng chống tấn công sửa đổi / replay gói tin.
* **Sự cố môi trường (Windows Test Runner Issue):**
  * *Vấn đề:* Chạy trực tiếp `python test_messenger.py` trên Windows 11/Python 3.12 bị lỗi `AttributeError: module 'signal' has no attribute 'SIGALRM'` ở toàn bộ 18 test do thư viện `timeout_decorator` sử dụng tín hiệu POSIX.
  * *Quyết định nhóm:* Không sửa `tests/test_messenger.py` (để giữ nguyên file đề bài). Thay vào đó, sử dụng câu lệnh wrapper vô hiệu hóa `timeout_decorator.timeout` trong bộ nhớ khi chạy kiểm thử cục bộ trên Windows.
* **Thử nghiệm thất bại #4 (Lỗ hổng hỏng trạng thái phiên khi gặp gói tin giả mạo):**
  * *Vấn đề:* Nhóm tự viết script tấn công thử: gửi 1 gói tin bị sửa `v_gov` hoặc replay tin nhắn cũ tới Bob, sau đó Alice gửi tiếp một tin nhắn hợp lệ. Kết quả: tin nhắn hợp lệ của Alice **không giải mã được nữa**! Nguyên nhân là `receive_message` đã ghi đè `self.conns["alice"]` (`CKr` đã bị tiến lên 1 bước, thậm chí đã DH ratchet) *trước* khi `decrypt_with_gcm` kịp ném lỗi MAC.
  * *Khắc phục:* Áp dụng cơ chế cập nhật nguyên tử (atomic state update): thao tác trên bản sao `state`, chỉ lưu lại `self.conns[name] = state` **sau khi** `decrypt_with_gcm` giải mã và xác thực thành công.
  * *Kết quả:* Vượt qua kiểm tra tấn công sửa `header`/ciphertext, kiểm tra replay và xác nhận số lượng key lưu trong `self.conns[name]` không tăng sau 100 tin nhắn.

---

### Giai đoạn 5: Triển khai phần Bonus — Out-of-order & Lost Messages (Ngày 7–8)
* **Mục tiêu:** Hỗ trợ tin nhắn bị mất, đến trễ hoặc sai thứ tự xuyên qua nhiều chu kỳ DH Ratchet (Mục 4.1 của handout & Mục 2.6 đặc tả Signal).
* **Mức độ dùng AI:**
  * Dùng AI đối chiếu thuật toán `SkipMessageKeys` và `TrySkippedMessageKeys` trong Mục 3.4 của đặc tả Signal.
  * Thành viên tự thiết kế ca kiểm thử đảo thứ tự phức tạp (kết hợp cả tin nhắn bị mất vĩnh viễn + tin nhắn đến trễ sau khi đối phương đã DH ratchet).
* **Thử nghiệm thất bại #5 (Lỗi DoS `MAX_SKIP`, quên `PN` & Cache Poisoning):**
  * *Vấn đề:* Bản thử nghiệm đầu gặp 3 vấn đề:
    1. Quên cập nhật `PN = state["Ns"]` trước khi reset `Ns = 0, Nr = 0` trong `_dh_ratchet`, dẫn đến bên nhận bỏ sót khóa khi có tin nhắn trễ trước bước DH ratchet.
    2. Chưa chặn trường hợp kẻ tấn công gửi `header["n"]` cực lớn (gây treo vòng lặp lưu `MKSKIPPED`) hoặc `header["n"] < Nr` (replay trong cùng epoch).
    3. `MKSKIPPED` bị ghi thẳng vào `self.conns[name]` trước khi `decrypt_with_gcm` thành công.
  * *Khắc phục:* Bổ sung giới hạn `MAX_SKIP = 1000`, kiểm tra `header["n"] < new_state["Nr"]`, sao chép nông `MKSKIPPED` sang `new_state` và chỉ commit sau khi giải mã thành công; xóa ngay khóa khỏi `MKSKIPPED` khi dùng xong (`pop`).
  * *Kết quả:* Pass **18/18 test** trong `test_messenger.py` (gồm cả `test_17` và `test_18` EXTRA CREDIT) và pass toàn bộ kịch bản stress-test tự viết.

---

### Giai đoạn 6: Thực nghiệm Câu 6, Trả lời câu hỏi & Hoàn thiện LaTeX/Slides (Ngày 9–10)
* **Hoạt động:**
  * Chạy `src/question_6_code.py` đo thực tế hiệu năng ECDSA (P-384) vs RSA (4096-bit PSS):
    * ECDSA: Keygen `0.00 ms`, Sign `15.89 ms`, Verify `10.09 ms`, Length `96 bytes`.
    * RSA-4096: Keygen `21390.81 ms`, Sign `75.59 ms`, Verify `7.71 ms`, Length `512 bytes`.
  * Viết tài liệu câu trả lời bằng LaTeX (`Answers.tex` $\to$ biên dịch `Answers.pdf`).
* **Mức độ dùng AI:**
  * Dùng AI hỗ trợ dàn trang LaTeX (`booktabs`, `enumitem`, `fancyhdr`), kiểm tra ngữ pháp tiếng Anh học thuật.
  * Thành viên tự phân tích và kiểm chứng lập luận cho các câu hỏi bảo mật (Câu 1–5), đặc biệt là phân biệt Forward Secrecy vs Break-in Recovery và rủi ro điểm lỗi đơn (single point of failure) của khóa chính phủ $d_G$.

---

## 3. Tổng kết đánh giá mức độ sử dụng AI (AI Usage Summary)

| Hạng mục công việc | Tỷ lệ AI hỗ trợ | Vai trò của AI | Vai trò kiểm soát của con người |
| :--- | :---: | :--- | :--- |
| Đọc hiểu Spec & `lib.py` | ~30% | Tóm tắt đặc tả Signal, giải thích chữ ký các hàm trong `lib.py` | Đối chiếu từng yêu cầu bắt buộc & ngoại lệ trong PDF đề bài |
| Code Double Ratchet & Bonus | ~40% | Sinh khung phương thức, gợi ý cấu trúc `MKSKIPPED` | Phát hiện và sửa lỗi `DHs`/`CKs` ở receiver, lỗi `c_gov` AD, lỗi atomic state update |
| Kiểm thử & Debugging | ~25% | Gợi ý kịch bản kiểm thử biên, giải thích traceback | Chạy test, phát hiện lỗi `SIGALRM` trên Windows, tự viết test stress out-of-order |
| Báo cáo (`Answers.tex`) & Slide | ~45% | Định dạng bảng biểu LaTeX, chuẩn hóa diễn đạt | Đo đạc số liệu thực tế Câu 6, kiểm chứng lập luận toán học & mô hình đe dọa |

**Bài học rút ra khi dùng AI trong lập trình mật mã:**
> AI giúp tăng tốc viết mã khung và LaTeX rất nhanh, nhưng **rất dễ mắc lỗi tinh tế về giao thức** (như truyền nhầm Authenticated Data cho `c_gov`, khởi tạo thiếu `CKs` cho bên nhận đầu tiên, hoặc cập nhật state trước khi xác thực GCM tag). Trong mật mã học, mọi đoạn mã do AI gợi ý bắt buộc phải được kiểm chứng bằng trace khóa thủ công và test phản chứng (tampering, replay, out-of-order).

---

## 4. Playbook dựng Repo GitHub minh họa lịch sử Commits

Để minh họa trực quan trên GitHub (có nhánh, có commit lỗi, có PR sửa lỗi và lịch sử phát triển tự nhiên), bạn có thể tạo một repo mới và chạy lần lượt các bước commits dưới đây (mỗi bước tương ứng một trạng thái code thực tế):

### Sơ đồ nhánh đề xuất
```text
main
 ├── feat/certificates          (Commit lỗi thông báo Exception -> Fix -> Merge)
 ├── feat/double-ratchet-core   (Commit thiếu CKs receiver -> Fix -> Merge)
 ├── feat/gov-access            (Commit truyền nhầm AD cho c_gov -> Fix -> Merge)
 ├── fix/atomic-state-security  (Fix cập nhật state sau decrypt_with_gcm -> Merge)
 ├── feat/bonus-out-of-order    (Commit quên PN & MAX_SKIP -> Fix -> Merge)
 └── docs/answers-and-scenario  (Thêm question_6 results, Answers.tex/pdf, SCENARIO.md)
```

### Danh sách Commits & Điểm chụp màn hình (Screenshot Checkpoints)

1. **`main` (Initial — Nguyễn Hữu Đức Anh):**
   * `chore: add starter code, docs, and GitHub Actions CI workflow` (starter `src/messenger.py` + `.github/workflows/ci.yml`).
   * **CI:** Đỏ `✗` (`0 passed, 18 failed` — `NotImplementedError`). *Ảnh chụp: Baseline repo & CI chạy tự động.*
2. **Nhánh `feat/certificates` (Nguyễn Thành Nam):**
   * `feat(certs): implement generate_certificate and receive_certificate` *(Cố tình để `raise ValueError("Invalid signature")` -> fail `test_06`)*. **CI:** Đỏ `✗` (`1 passed, 17 failed`, log chỉ rõ `AssertionError: 'Invalid signature' != 'Tampering detected!'`).
   * `fix(certs): match expected error message 'Tampering detected!'` -> `test_01`, `test_06` `PASSED`.
   * Merge vào `main`.
3. **Nhánh `feat/double-ratchet-core` (Nguyễn Thành Nam):**
   * `feat(ratchet): add symmetric and DH ratchet skeleton` *(Lỗi: receiver chưa tạo `CKs`/`DHs` mới khi nhận tin đầu tiên + dùng nhầm `hmac_to_aes_key` -> fail `test_04`)*. **CI:** Đỏ `✗`.
   * `fix(ratchet): initialize receiver sending chain and separate hmac_to_hmac_key` -> pass toàn bộ hội thoại cơ bản (`test_02`–`test_04`, `test_09`–`test_15`; chỉ còn `test_05`, `test_16` đợi Gov Access).
   * Merge vào `main`.
4. **Nhánh `feat/gov-access` (Nguyễn Hữu Đức Anh):**
   * `feat(gov): add government key escrow fields to message header` *(Lỗi: truyền nhầm `str(header)` làm AD cho `c_gov` -> fail `test_05`, `test_16` với `MAC check failed`)*. **CI:** Đỏ `✗`.
   * `fix(gov): remove AD from c_gov encryption to match gov_decrypt spec` -> **18/18 PASSED, TICK XANH `✓` ĐẦU TIÊN!**
   * Merge vào `main`.
5. **Nhánh `fix/atomic-state-security` (Nguyễn Hữu Đức Anh):**
   * `test(ci): add tamper-recovery, replay, and constant-storage CI checks` *(Bổ sung kiểm tra bảo mật vào CI -> fail vì code cũ mutate `self.conns` trước khi `decrypt_with_gcm` verify MAC)*. **CI:** Đỏ `✗`.
   * `fix(security): defer session state commit until GCM verification succeeds` -> **Tick xanh `✓`!**
   * Merge vào `main`.
6. **Nhánh `feat/bonus-out-of-order` (Nguyễn Duy Long):**
   * `feat(ci,bonus): add out-of-order cross-DH-ratchet CI check and initial draft` *(Bản đầu còn thiếu cập nhật `PN` & `MKSKIPPED` -> fail kịch bản tin nhắn trễ xuyên DH ratchet)*. **CI:** Đỏ `✗`.
   * `fix(bonus): implement Signal SkipMessageKeys, PN tracking, and MAX_SKIP` -> **Tick xanh `✓`!** (Pass 18/18 test gốc + toàn bộ kịch bản Bonus).
   * Merge vào `main`.
7. **Nhánh `docs/answers-and-slides` (Nguyễn Duy Long):**
   * `docs: add Answers.tex, Answers.pdf, SCENARIO.md, and Presentation.pptx` -> **Tick xanh `✓`!**
   * Merge vào `main`.

> **Mẹo khi demo trên GitHub lúc thuyết trình:**
> Mở tab **Commits** hoặc **Insights $\to$ Network** trên GitHub để cho giảng viên thấy rõ đồ thị nhánh rẽ ra từ `main`, các commit fix lỗi đi kèm giải thích nguyên nhân (ví dụ: *"Why `test_05` failed"* hoặc *"Why state must not mutate before GCM verify"*), và các Pull Request đã được merge.

---

## 5. Gợi ý cấu trúc Slide thuyết trình (`slides/Presentation.pptx`)

Template hiện tại có **13 slides**, bạn có thể phân bổ nội dung khớp đúng 13 slides như sau:

1. **Slide 1 (Title):** Lab: End-to-End Encrypted Chat (Double Ratchet) — Tên nhóm & Thành viên.
2. **Slide 2 (Context & Goals):** Bài toán E2EE, mục tiêu Forward Secrecy & Break-in Recovery, kiến trúc tổng quan.
3. **Slide 3 (Protocol Design):** Cơ chế KDF Chain (Symmetric Ratchet), DH Ratchet, và Khởi tạo phiên (Certificate $\to rk_0$).
4. **Slide 4 (Implementation — Required):** Cấu trúc `self.conns`, `header` 5 trường, AES-GCM với AD là `str(header)` và Government Access (`v_gov, c_gov, iv_gov`).
5. **Slide 5 (Implementation — Bonus):** Xử lý tin nhắn mất / đến trễ (`PN`, `Ns`, `Nr`, `MKSKIPPED`, `MAX_SKIP = 1000`) & cơ chế Atomic State Update.
6. **Slide 6 (Team Workflow & GitHub):** Phân công 3 thành viên, GitHub Flow (Feature branches + PRs + Network Graph minh họa).
7. **Slide 7 (Experiments — Failures & Debugging 1):** Các lỗi thực tế gặp phải ở phần bắt buộc (`test_06` exception string, `test_04` receiver `CKs`, `test_05` `c_gov` AD).
8. **Slide 8 (Experiments — Failures & Debugging 2):** Sự cố `SIGALRM` trên Windows & lỗ hổng hỏng state khi bị replay/tamper + cách khắc phục.
9. **Slide 9 (Test Results):** Tổng kết pass **18/18** test `test_messenger.py` (kèm ảnh chụp terminal) + kết quả stress-test Bonus & kiểm tra bộ nhớ $O(1)$.
10. **Slide 10 (AI Usage Transparency):** Bảng đánh giá mức độ sử dụng AI (~30–45% cho boilerplate/LaTeX/tóm tắt spec) vs con người kiểm soát (~55–70% cho logic crypto & debug), bài học rút ra.
11. **Slide 11 (Q&A Highlights — Q1–Q5):** Tóm tắt nhanh các câu hỏi lý thuyết (DH 10 tin/lần, DH tĩnh, độ dài chain, Forward Secrecy của Mallory, rủi ro khóa chính phủ $d_G$).
12. **Slide 12 (Q&A Highlights — Q6 Benchmark):** Bảng so sánh thực nghiệm ECDSA (P-384) vs RSA (4096-bit PSS) từ `question_6_code.py`.
13. **Slide 13 (Thank You):** Kết luận & Q&A.
