# Double Ratchet — 4-Actor WSL Terminal Demo

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![PyCryptodome](https://img.shields.io/badge/PyCryptodome-3.20.0-4B8BBE)
![Protocol](https://img.shields.io/badge/Protocol-Signal%20Double%20Ratchet-2EA043)
![Environment](https://img.shields.io/badge/Env-WSL%20%2F%20Linux-FCC624?logo=linux&logoColor=black)
![tmux](https://img.shields.io/badge/Layout-tmux%202x2-1BB91F?logo=tmux&logoColor=white)

Demo tương tác 4 tiến trình độc lập chạy trực tiếp trên [`src/messenger.py`](src/messenger.py) (không chỉnh sửa bất kỳ file đề bài nào trong `src/` hay `tests/`).

---

## 1. Yêu cầu, Khởi chạy & Điều hướng

### Yêu cầu (Requirements)
- **Môi trường:** WSL (Ubuntu/Debian) hoặc Linux
- **Python:** `python3` (khuyến nghị Python 3.10+)
- **Thư viện Python** ([`requirements.txt`](requirements.txt)):
  - `pycryptodome==3.20.0` (ECC P-384, ECDSA, AES-GCM, HMAC, HKDF)
  - `timeout_decorator==0.5.0` (dùng khi chạy `tests/test_messenger.py`)
- **Công cụ terminal:** `tmux` (khuyến nghị để tự chia 4 pane 2×2; nếu không có sẽ fallback sang `wt.exe` hoặc chạy tay)

### Cài đặt & Khởi chạy

Trong WSL, tại thư mục gốc của repo:

```bash
pip install -r requirements.txt
sudo apt install tmux   # bỏ qua nếu đã cài tmux

chmod +x demo.sh
./demo.sh
```

Script tự động kiểm tra `python3` + `pycryptodome`, khởi chạy broker (`demo/broker.py`) và mở **4 terminal panes (2×2)** bằng `tmux`:

| Vị trí | Tác tử | Quyền truy cập khóa |
| :--- | :--- | :--- |
| **Trên trái** | `ALICE` | `CA_pub`, `Gov_pub`, cert của Bob (không có `d_G`) |
| **Trên phải** | `BOB` | `CA_pub`, `Gov_pub`, cert của Alice (không có `d_G`) |
| **Dưới trái** | `ADVERSARY (Mallory)` | **Chỉ** thấy header + ciphertext trên mạng (không có private key) |
| **Dưới phải** | `GOVERNMENT (Escrow)` | Giữ khóa bí mật chính phủ $d_G$ để giải mã hợp pháp |

**Cách chuyển giữa 4 màn hình trong `tmux`:**
- **Click chuột** trực tiếp vào ô muốn gõ (đã bật `mouse on`).
- Hoặc nhấn **`Ctrl + b`**, thả tay ra, rồi nhấn **phím mũi tên** (`↑` `↓` `←` `→`).
- Phóng to/thu nhỏ 1 ô tạm thời: `Ctrl + b` rồi `z`.
- Thoát session: `Ctrl + b` rồi `d` (hoặc gõ `/quit` / `quit` ở từng ô).

---

## 2. Phần A — Kịch bản tốt (Hoạt động bình thường & Phòng thủ)

> Chạy lần lượt khi mới mở `./demo.sh` (mặc định `mode = auto`).

### A1. Xác thực CA & Hội thoại 2 chiều (DH Ratchet)
Mục tiêu: chứng minh 2 bên trao đổi khóa an toàn qua CA và tự động đổi khóa DH mỗi khi đổi lượt gửi.

1. Ở `alice>`: gõ `xin chao bob` → nhấn Enter.
   - `BOB` hiện: `[RECV #1] alice (n=0, pn=0): xin chao bob`
   - `ADVERSARY` chỉ thấy bản mã: `[TAP #1] [SEEN] alice->bob n=0 pn=0 ct=...`
   - `GOVERNMENT` tự giải mã: `[ESCROW #1] alice->bob (n=0): xin chao bob`
2. Ở `alice>`: gõ `/state` → xem `DHs.pub`, `DHr`, `rk`, `CKs`, `CKr`, `Ns=1`, `Nr=0`.
3. Ở `bob>`: gõ `chao alice nhe` → nhấn Enter.
   - `ALICE` nhận `[RECV #2] bob (n=0, pn=0): chao alice nhe`.
4. Ở `alice>`: gõ `/state` → đối chiếu lại: `DHr`, `rk`, `CKs`, `CKr` **đã thay đổi hoàn toàn** do vừa diễn ra một bước **DH Ratchet**.

### A2. Gửi chuỗi tin liên tiếp không chờ phản hồi (Symmetric Ratchet)
Mục tiêu: chứng minh mỗi tin nhắn dùng 1 message key riêng dù không có DH Ratchet mới.

1. Ở `alice>`: gõ `/burst 4`.
2. Quan sát:
   - `BOB` nhận đủ 4 tin liên tiếp (`n=0, 1, 2, 3`).
   - `ADVERSARY` thấy 4 ciphertext khác nhau hoàn toàn.
3. Ở `alice>`: gõ `/state` → `Ns` tăng lên 4, `CKs` đã xoay qua 4 lần HMAC KDF, `MKSKIPPED=0`.

### A3. Gói tin bị mất trên đường truyền (Lost Message)
Mục tiêu: mất 1 tin giữa chuỗi không làm tê liệt các tin phía sau.

1. Ở `adv>`: gõ `mode intercept`.
2. Ở `alice>`: gõ `/burst 3` (giả sử sinh `#7`, `#8`, `#9` — tất cả bị `[HELD]` ở Mallory).
3. Ở `adv>`: gõ `list` để kiểm tra ID 3 gói vừa bị giữ.
4. Ở `adv>`: gõ `drop 8` (giả lập gói `#8` bị mất vĩnh viễn trên mạng).
5. Ở `adv>`: gõ `fwd 7`, rồi `fwd 9`.
6. Kết quả:
   - `BOB` **vẫn giải mã được** `#7` và `#9` bình thường.
   - Ở `bob>`: gõ `/state` → thấy `MKSKIPPED=1` (lưu tạm khóa của gói `#8` bị thiếu, không làm kẹt phiên).
7. Ở `adv>`: gõ `mode auto` để trả lại đường truyền bình thường.

### A4. Tin nhắn đến trễ & đảo thứ tự xuyên qua DH Ratchet (Bonus — `MKSKIPPED` & `PN`)
Mục tiêu: minh họa tính năng khó nhất của Double Ratchet — tin nhắn cũ từ epoch trước vẫn giải mã được **sau khi** đối phương đã DH Ratchet sang epoch mới.

1. Ở `adv>`: gõ `mode intercept`.
2. Ở `alice>`: gõ `/burst 3` (giả sử tạo `#10`, `#11`, `#12` — đều đang bị giữ).
3. Ở `adv>`: gõ `fwd 10` → Bob nhận `#10`.
4. Ở `bob>`: gõ `tra loi nhanh` (tạo `#13` — **Bob thực hiện DH Ratchet sang epoch mới**).
5. Ở `adv>`: gõ `fwd 13` → Alice nhận reply của Bob (epoch mới đã hoạt động).
6. Ở `adv>`: gõ `reorder 12 11` (gửi `#12` trước, `#11` sau — **ngược thứ tự & thuộc epoch cũ**).
7. Kết quả: `BOB` vẫn giải mã chính xác cả `#12` lẫn `#11` nhờ lưu `PN` và bảng `MKSKIPPED`!
8. Ở `adv>`: gõ `mode auto`.

### A5. Government Escrow hợp pháp
- Mọi gói tin hợp lệ đều được `GOVERNMENT` giải mã tự động bằng khóa bí mật $d_G$ thông qua `(v_gov, c_gov, iv_gov)`.
- Có thể kiểm tra lại ở `gov>` bằng lệnh `list` hoặc `decrypt all`.

---

## 3. Phần B — Kịch bản xấu (Mallory nắm thượng phong → Bị dập tắt từng bước)

> Kịch bản này được thiết kế theo mạch kể chuyện kịch tính khi thuyết trình: **Mallory ban đầu kiểm soát hoàn toàn đường truyền**, nhưng từng đòn tấn công đều bị Double Ratchet bẻ gãy — kết thúc bằng cảnh báo bảo mật thực tế về khóa chính phủ $d_G$.

### Hồi 1: Mallory chiếm quyền kiểm soát mạng (`mode intercept`)
1. Ở `adv>`: gõ `mode intercept`.
   - Màn hình tất cả các bên hiện `[NET] [WIRE] Mode set to 'intercept' by adversary`.
2. Ở `alice>`: gõ `chuyen khoan 1000$ cho bob`.
3. Ở `alice>`: gõ `ma OTP la 482910`.
4. Ở `adv>`: gõ `list`.
   - **Tình thế lúc này:** Alice và Bob gửi tin nhưng **không tin nào tới nơi**. Toàn bộ gói tin nằm gọn trong hàng đợi `[HELD]` của Mallory (`#id` ví dụ `#1`, `#2`). Mallory đang ở thế thượng phong tuyệt đối về mặt đường truyền — có thể giữ, vứt bỏ, tráo đổi, hoặc sửa bất kỳ byte nào.
   - *Tuy nhiên, dù giữ hết gói tin, Mallory vẫn chỉ thấy `ct=...` vô nghĩa.*

### Hồi 2: Mallory tung liên hoàn 5 đòn tấn công → Bị dập tắt toàn bộ

*(Giả sử gói tin đầu tiên đang có trong `adv> list` là `#1`; thay số `1` bằng ID thực tế trên màn hình của bạn.)*

1. **Đòn 1 — Giả mạo chứng chỉ (MITM Identity Spoofing):**
   - Ở `adv>`: gõ `fakecert bob`.
   - **Bị dập tắt:** Ở `BOB` lập tức hiện màu đỏ:
     `[DEFENSE] Rejected certificate for 'alice' (FORGED CERT): Tampering detected!`
   - *Cơ chế:* Chữ ký ECDSA P-384 của CA không khớp.

2. **Đòn 2 — Sửa nội dung tin nhắn / Header / Escrow (`tamper`):**
   - Ở `adv>`: gõ `tamper ct 1` (lật bit trong ciphertext).
   - Ở `adv>`: gõ `tamper hdr 1` (sửa `header["n"]` giả).
   - Ở `adv>`: gõ `tamper gov 1` (phá hỏng `c_gov` nhằm qua mặt chính phủ).
   - **Bị dập tắt:** Cả 3 gói đều bị `BOB` chặn đứng bằng lỗi xác thực AES-GCM:
     `[BLOCKED #1] ... ValueError: MAC check failed`
   - Riêng đòn `tamper gov 1`, `GOVERNMENT` cũng phát hiện `DECRYPT FAILED` ngay lập tức.
   - *Cơ chế:* Toàn bộ `header` được gắn làm Associated Data (`AD`) khi mã hóa AES-GCM.

3. **Đòn 3 — Phát lại gói tin cũ (Replay Attack):**
   - Trước tiên, cho 1 gói tin sạch đi qua (nếu `#1` chưa được forward): `adv>` gõ `fwd 1` → Bob nhận thành công.
   - Sau đó, Mallory phát lại đúng gói đó: `adv>` gõ `replay 1`.
   - **Bị dập tắt:** `BOB` hiện:
     `[BLOCKED #1] ... [replay]: ValueError: Replay or already-decrypted message.`
   - *Cơ chế:* `header["n"] < Nr` và khóa cũ đã bị xóa sau khi dùng.

4. **Đòn 4 — Đổi hướng gói tin (Wrong Recipient Attack):**
   - Ở `adv>`: gõ `wrong 1`.
   - **Bị dập tắt:** `ALICE` từ chối giải mã gói tin không dành cho mình (`[BLOCKED #1] ... [wrong-recipient]`).

5. **Đòn 5 — Tấn công cạn kiệt bộ nhớ (DoS `MAX_SKIP`):**
   - Ở `adv>`: gõ `dos 1 9999` (giả mạo số thứ tự tin nhảy vọt lên `9999` để ép Bob tính 9999 khóa `MKSKIPPED`).
   - **Bị dập tắt:** `BOB` chặn ngay lập tức:
     `[BLOCKED #1] ... [dos(n=9999)]: ValueError: Too many skipped messages.`
   - *Cơ chế:* Giới hạn an toàn `MAX_SKIP = 1000`.

### Hồi 3: Phản công & Phục hồi nguyên tử (Atomic State Recovery)
Mục tiêu: chứng minh sau cả 5 đòn tấn công liên tiếp, Mallory **không làm hỏng trạng thái phiên** của Alice và Bob.

1. Ở `adv>`: gõ `mode auto` (hoặc `fwd 2` để thả gói `ma OTP la 482910` còn đang giữ).
2. Ở `alice>`: gõ `van an toan chu bob?`.
3. Ở `bob>`: gõ `rat an toan, moi don tan cong deu bi chan!`.
4. **Kết quả:** Mọi tin nhắn hợp lệ đi qua **giải mã bình thường**, không bị lệch khóa hay sập phiên.
   - *Cơ chế:* `receive_message()` thao tác trên bản sao state và chỉ commit vào `self.conns[name]` **sau khi** AES-GCM xác thực thành công.

### Hồi 4 (Cú twist cảnh báo): Điểm yếu không nằm ở Double Ratchet, mà ở Backdoor $d_G$
Khi thuyết trình, đây là đoạn kết nối trực tiếp tới câu hỏi phân tích bảo mật (Single Point of Failure):

1. Không thể phá Double Ratchet bằng tấn công mạng, Mallory chuyển sang mục tiêu **khóa chính phủ $d_G$**:
   - Ở `adv>`: gõ `steal_gov` *(hoặc ở `gov>`: gõ `leak`)*.
2. Cả 4 màn hình đồng loạt nổ cảnh báo:
   `[ALERT] Government private key d_G leaked!`
3. Ở `adv>`: gõ `decrypt all`.
4. **Hậu quả:** Toàn bộ tin nhắn **trong quá khứ** (dù đã xóa session key!) lẫn **mọi tin nhắn tương lai** đều hiện rõ plaintext ngay trên terminal Mallory.
   - *Bài học:* Double Ratchet bảo vệ tuyệt đối **Forward Secrecy** & **Break-in Recovery** trước attacker trên mạng, nhưng việc nhúng **key escrow bắt buộc ($d_G$)** tạo ra một **single point of failure** phá vỡ tính chất E2EE nếu $d_G$ bị lộ.

---

## 4. Bảng tra cứu nhanh các lệnh

### `alice>` và `bob>`
| Lệnh | Ý nghĩa |
| :--- | :--- |
| `<text>` | Gửi tin nhắn mã hóa tới đối phương |
| `/burst <n>` | Gửi liên tiếp `n` tin nhắn (1–20) |
| `/state` | Xem trạng thái mật mã nội bộ (`Ns`, `Nr`, `PN`, `rk`, `CKs`, `CKr`, `DHs`, `DHr`, `MKSKIPPED`) |
| `/help` / `/quit` | Xem hướng dẫn / thoát |

### `adv>` (Mallory)
| Lệnh | Ý nghĩa |
| :--- | :--- |
| `mode auto` / `mode intercept` | Chuyển giữa thả tự động và giữ gói thủ công (MITM) |
| `list` | Xem danh sách gói đã bắt & đang giữ |
| `fwd <id\|all>` | Cho gói tin đi tiếp |
| `drop <id>` | Vứt bỏ gói tin (giả lập mất gói) |
| `reorder <id1> <id2> ...` | Thả các gói theo thứ tự tùy ý |
| `tamper ct\|hdr\|gov <id>` | Sửa ciphertext / header / `c_gov` rồi gửi đi |
| `replay <id>` | Phát lại gói tin cũ |
| `wrong <id>` | Đổi hướng gói tin về sai người nhận |
| `dos <id> [n]` | Giả mạo `header["n"]=9999` (kiểm thử `MAX_SKIP`) |
| `fakecert <alice\|bob>` | Bơm chứng chỉ giả mạo chữ ký CA |
| `steal_gov` | Mô phỏng đánh cắp khóa chính phủ $d_G$ |
| `decrypt <id\|all>` | Giải mã toàn bộ gói tin đã bắt bằng $d_G$ bị lộ |

### `gov>` (Government Escrow)
| Lệnh | Ý nghĩa |
| :--- | :--- |
| `list` | Xem danh sách gói tin đã chặn thu |
| `decrypt <id\|all>` | Giải mã lại gói tin bằng $d_G$ |
| `leak` | Mô phỏng rò rỉ $d_G$ sang Mallory |

---

## 5. Đối chiếu với toàn bộ mục tiêu bài lab (Checklist)

Bảng dưới giúp xác nhận những gì demo **đã trực quan hóa** và 2 phần bài lab được kiểm chứng **ngoài demo**:

| Mục tiêu bài lab | Trong demo này |
| :--- | :--- |
| **CA & chống giả mạo certificate** (`test_01`, `test_06`) | ✅ `A1`, `B-Hồi 2 Đòn 1` (`fakecert`) |
| **Symmetric Ratchet & semantic security** (`test_09`, Q1, Q3) | ✅ `A2` (`/burst 4` + `/state` xem độ dài sending chain `Ns`) |
| **DH Ratchet & 2-way conversation** (`test_03`, `test_04`, `test_10`) | ✅ `A1` (`/state` thấy `DHr`, `rk`, `CKs`, `CKr` đổi sau mỗi lượt trả lời) |
| **Forward Secrecy & bộ nhớ $O(1)$** (Q4) | ✅ `A1`/`A2`: khóa cũ bị xóa ngay sau khi dùng (`MKSKIPPED=0`, `self.conns` chỉ giữ 1 bộ `rk`/`CKs`/`CKr` hiện tại) |
| **Break-in Recovery** (Q2) | ℹ️ Lý thuyết/đối chiếu qua `DHs`/`DHr` đổi mới mỗi epoch trong `/state` (demo chưa có lệnh "steal Alice's session state" để tự động cho xem recovery) |
| **Chống Replay, Tamper (AD), Wrong Recipient, DoS `MAX_SKIP`** (`test_07`, `test_08`) | ✅ `B-Hồi 2 Đòn 2–5` |
| **Atomic State Recovery** (gói lỗi không làm hỏng phiên) | ✅ `B-Hồi 3` |
| **Out-of-order & mất tin xuyên DH Ratchet** (`test_17`, `test_18`) | ✅ `A3`, `A4` (`drop`, `reorder`, `MKSKIPPED`, `PN`) |
| **Government Escrow & rủi ro Single Point of Failure** (`test_05`, `test_16`, Q5) | ✅ `A5`, `B-Hồi 4` (`steal_gov` / `leak` → phá cả quá khứ lẫn tương lai). *Ghi chú Q5a:* ngoài rủi ro lộ $d_G$, tội phạm còn có thể dùng app không có escrow hoặc tự mã hóa thêm 1 lớp trước khi gửi |
| **Nhiều cuộc hội thoại đồng thời** (`test_11`–`test_16`) | ⚪ Ngoài phạm vi 4-terminal (đã kiểm chứng bằng `tests/test_messenger.py`) |
| **So sánh ECDSA P-384 vs RSA-4096** (Q6) | ⚪ Chạy riêng bằng `python3 src/question_6_code.py` |
