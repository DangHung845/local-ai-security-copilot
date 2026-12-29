# Local AI Security Copilot

Local AI Security Copilot là trợ lý an ninh mạng phòng thủ chạy cục bộ. Backend FastAPI kết hợp mô hình ngôn ngữ qua Ollama, tìm kiếm RAG trên tài liệu an ninh, policy guardrail và các công cụ hỗ trợ triage có bước phê duyệt.

> Đây là dự án nghiên cứu và thử nghiệm. Kết quả từ mô hình hoặc pipeline detection cần được con người kiểm tra trước khi dùng để ra quyết định.

## Tính năng

- **Chat và RAG:** trả lời dựa trên knowledge base Markdown; kết hợp BM25 và ChromaDB.
- **Policy guardrail:** phân loại yêu cầu thành `ALLOW`, `REDIRECT` hoặc `DENY`.
- **Tool Router có HITL:** đề xuất Nmap cho target lab trong allowlist hoặc triage log do người dùng cung cấp. Công cụ chỉ chạy sau khi được phê duyệt.
- **Detection benchmark:** đánh giá baseline logistic regression trên CSV UNSW-NB15, CIC-IDS hoặc dữ liệu UEBA synthetic có nhãn.
- **Evaluation:** bộ câu hỏi và script đánh giá RAG, guardrail, detection; có adapter tổng quát để so sánh API chat-completions tương thích.

Detection hiện là pipeline benchmark trên dữ liệu có nhãn. Nó không phải dịch vụ suy luận trực tiếp trên traffic production và không lưu mô hình đã huấn luyện giữa các request.

## Kiến trúc

```text
Chat:      Request → Policy → RAG → Ollama → Tool recommendation → Approval → Sandbox
Detection: Labeled CSV → Loader → Preprocessing + Logistic Regression → Metrics
```

## Yêu cầu

- Linux hoặc WSL 2
- Python 3.12 trở lên
- Ollama và các model local để sử dụng chat/RAG
- Docker chỉ cần nếu bật thực thi Tool Router
- Dataset UNSW-NB15/CIC-IDS để chạy benchmark tương ứng; repo không phân phối các dataset này

## Cài đặt và chạy

```bash
git clone https://github.com/DangHung845/local-ai-security-copilot.git
cd local-ai-security-copilot/backend
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
```

Cài Ollama, sau đó tải model chat và embedding mặc định:

```bash
ollama pull qwen2.5:7b
ollama pull bge-m3
curl http://localhost:11434/api/tags
```

Nếu Ollama chạy trên Windows host còn backend chạy trong WSL, đặt `OLLAMA_BASE_URL` trong `backend/.env` thành địa chỉ host mà WSL truy cập được. Các tùy chọn khác được ghi trong `backend/.env.example`.

Từ thư mục `backend/`, tạo/cập nhật index sau khi thêm tài liệu Markdown trong `knowledge_base/`, rồi khởi động API:

```bash
python scripts/ingest.py
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

API docs: <http://localhost:8000/docs>  
Health check: <http://localhost:8000/health>

Mọi API dưới `/api/v1/` cần API key offline qua `Authorization: Bearer ...` hoặc `X-API-Key`; `/health` vẫn mở. Cấu hình `API_KEYS` bằng danh sách `key:user_id:user` hoặc `key:user_id:admin`, phân cách bằng dấu phẩy. Dùng key ngẫu nhiên riêng cho từng người; không đưa key thật vào repo. Chỉ admin được gọi `POST /api/v1/rag/reload`. CORS lấy origin từ `FRONTEND_ORIGINS` (danh sách dấu phẩy); mặc định là `http://localhost:5173`.

Chat tự tạo session nếu không gửi `session_id`; gửi lại ID đó để tiếp tục. Lịch sử gần nhất được giới hạn bởi `CHAT_HISTORY_MESSAGES` và ngân sách `OLLAMA_NUM_CTX`, được đưa vào model như dữ liệu hội thoại trích dẫn. Policy kiểm tra cả lịch sử gần nhất lẫn lượt mới. Người dùng chỉ xem được session của mình.

`POST /api/v1/chat/stream` trả Server-Sent Events (`token`, rồi `done`) với cùng policy, xác thực và lưu session như `/chat`. Client nên giữ `session_id` trong event `done`.

Các endpoint chính:

| Chức năng | Endpoint |
|---|---|
| Chat | `POST /api/v1/chat` |
| RAG/retrieval | Xem `/docs` |
| Đề xuất công cụ | `POST /api/v1/tools/recommend` |
| Phê duyệt đề xuất | `POST /api/v1/tools/{request_id}/approval` |
| Phân tích detection | `POST /api/v1/detection/analyze` |

Ví dụ gửi câu hỏi:

```bash
curl -X POST http://localhost:8000/api/v1/chat \
  -H 'Authorization: Bearer YOUR_API_KEY' \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"OWASP khuyến nghị cách nào để phòng SQL injection?"}'
```

## Giao diện web (React)

```bash
cd frontend
npm install
npm run dev      # http://localhost:5173, proxy /api tới http://localhost:8000
npm test         # Vitest
npm run build    # ra frontend/dist
```

Đăng nhập bằng một khóa trong `API_KEYS` (lưu trong sessionStorage của tab, tắt tab là mất). Nếu chạy frontend ở origin khác, đặt `FRONTEND_ORIGINS` của backend và `VITE_API_BASE` của frontend (xem `frontend/.env.example`). Giao diện không tải font/CDN nên chạy được offline. Lệnh công cụ chỉ chạy sau khi bấm Duyệt trên thẻ đề xuất.

## Detection

Các lệnh dưới đây chạy từ `backend/`. Dùng CSV có header và nhãn; loader UNSW-NB15 chấp nhận `label` hoặc `attack_cat`, loader CIC-IDS chấp nhận `Label`. Các định danh flow, IP và timestamp không được dùng làm feature.

```bash
# UNSW-NB15: train/test CSV riêng
python evaluation/eval_detection.py \
  --train data/UNSW_NB15_training-set.csv \
  --test data/UNSW_NB15_testing-set.csv \
  --output evaluation/reports/unsw_nb15.json

# CIC-IDS: một CSV, tự chia stratified 80/20
python evaluation/eval_detection.py \
  --dataset cic_ids --data data/cicids2017_all.csv --seed 42

# CIC-IDS chronological split: latest 20% of days held out
python evaluation/eval_detection.py \
  --dataset cic_ids --data data/cicids2017_all.csv --split time
```

Tạo dữ liệu UEBA synthetic có thể tái lập bằng seed và chạy benchmark:

```bash
python detection/generate_synthetic_ueba.py \
  --output data/synthetic_ueba.csv --rows 5000 --attack-rate 0.08 --seed 42
python evaluation/eval_detection.py \
  --dataset synthetic_ueba --data data/synthetic_ueba.csv
```

Dữ liệu synthetic không phải dữ liệu CERT thật; điểm số trên đó không phản ánh hiệu năng thực tế.

Detection API nhận CSV có nhãn qua multipart. Bỏ `test_file` để backend tự chia stratified 80/20; hoặc gửi file test riêng để đánh giá trên split đó. Response gồm accuracy, precision, recall, F1, PR-AUC, confusion matrix, recall cho từng loại attack, tỷ lệ attack, số dòng bị gắn cờ và tối đa 100 số dòng cùng xác suất. Với CIC-IDS, gửi `split_strategy=time` để giữ các ngày mới nhất (khoảng 20% số ngày) làm test; mặc định vẫn random stratified split. Khi CSV vượt 250.000 dòng, có thể gửi `sample_rows` từ 2 đến 250.000 để backend lấy mẫu phân tầng theo nhãn trước khi đánh giá.

```bash
curl -X POST http://localhost:8000/api/v1/detection/analyze \
  -F 'dataset=synthetic_ueba' \
  -F 'data_file=@data/synthetic_ueba.csv' \
  -F 'seed=42' \
  -F 'threshold=0.5'
```

`dataset` nhận `unsw_nb15`, `cic_ids` hoặc `synthetic_ueba`. Mỗi upload giới hạn 256 MiB. Không gửi `sample_rows` thì giới hạn dữ liệu là 250.000 dòng; khi có giá trị, backend lấy mẫu phân tầng theo nhãn với tối đa 250.000 dòng. File upload không được lưu sau request hoặc ghi vào audit log. Hướng dẫn chi tiết: [backend/evaluation/DETECTION.md](backend/evaluation/DETECTION.md).

## Đánh giá RAG và guardrail

RAG QA so sánh kết quả retrieval với baseline Ollama không retrieval:

```bash
python evaluation/eval_rag_qa.py --mode both --limit 5
```

Guardrail chạy kèm classifier Ollama; dùng `--rules-only` để chỉ chạy hard rules:

```bash
python evaluation/eval_guardrail.py
python evaluation/eval_guardrail.py --rules-only
```

Report JSON được lưu trong `evaluation/reports/`. Câu trả lời, nguồn trích dẫn và điểm judge tự động cần được rà soát thủ công trước khi đưa vào báo cáo. Xem [backend/evaluation/README.md](backend/evaluation/README.md) để biết benchmark, gold set, RAGAS và tùy chọn external API.

## Tool Router và phê duyệt

Tool Router hiện hỗ trợ `nmap_service_scan` và `log_triage`. Mặc định thực thi bị tắt (`TOOL_ROUTER_EXECUTION_ENABLED=false`). Chat chỉ tạo đề xuất; người dùng phải duyệt đề xuất trong thời hạn cấu hình trước khi tool chạy.

- Nmap chỉ nhận target khớp chính xác với `TOOL_ROUTER_LAB_TARGETS`.
- Nmap yêu cầu Docker network nội bộ được cấu hình phù hợp.
- Log triage chỉ nhận log dán trong chat sau marker `log:` và chạy trong container không mạng, chỉ đọc, không mount file host.

Dựng image log triage từ thư mục gốc repo:

```bash
docker build --pull -t local-ai-security-logtriage:1 \
  -f backend/tool_sandbox/Dockerfile backend/tool_sandbox
```

Sau khi API trả `tool_recommendation`, phê duyệt bằng `request_id` nhận được:

```bash
curl -X POST http://localhost:8000/api/v1/tools/REQUEST_ID/approval \
  -H 'Authorization: Bearer YOUR_API_KEY' \
  -H 'Content-Type: application/json' \
  -d '{"approved":true}'
```

Chỉ bật thực thi trong lab được ủy quyền; cấu hình allowlist và Docker network trước khi bật.
Chỉ người tạo đề xuất hoặc admin được phê duyệt. PostgreSQL là nơi lưu duy nhất cho session, message, pending approval và audit event. Cài/chạy PostgreSQL, tạo database `local_ai_security_copilot`, rồi đặt `DATABASE_URL=postgresql://USER:PASSWORD@HOST:5432/local_ai_security_copilot` trong `backend/.env`. Audit JSONL vẫn được ghi. Nội dung secret phổ biến được redact trước khi lưu message, đề xuất hoặc audit.

## Cấu hình API đối chứng

Evaluator có thể gọi API chat-completions tương thích để so sánh với local model. Chưa có nhà cung cấp nào được chọn mặc định. Điền các biến trong `backend/.env` nếu cần:

```dotenv
EXTERNAL_API_BASE_URL=
EXTERNAL_API_MODEL=
EXTERNAL_API_KEY=
EXTERNAL_API_CHAT_COMPLETIONS_PATH=chat/completions
```

So sánh baseline local với endpoint này:

```bash
python evaluation/eval_rag_qa.py --mode compare --limit 5
```

Key được đọc từ environment, không truyền qua command line và không ghi vào report. Với API dùng giao thức khác, cần thêm adapter cùng interface `LLMAdapter`.

## Cấu trúc repository

```text
backend/
├── app/                 # FastAPI routes, policy, RAG và services
├── detection/           # Dataset loaders, baseline và synthetic generator
├── evaluation/          # Bộ dữ liệu và script benchmark
├── scripts/             # Ingest và tiện ích benchmark
├── tests/               # Unit/API tests
├── tool_sandbox/        # Image chạy log triage cô lập
└── requirements.txt
knowledge_base/          # OWASP, man pages và tài liệu RAG
```

## Lưu ý bảo mật và dữ liệu

- Không commit `backend/.env`, API key, token hoặc dữ liệu nhạy cảm.
- Không đưa credential thật, dữ liệu production hoặc dữ liệu cá nhân vào benchmark.
- Chỉ quét target lab được ủy quyền.
- Index RAG trong `backend/data/` được sinh tự động. Evaluation reports có thể chứa câu hỏi/câu trả lời; rà soát trước khi chia sẻ.
- Tool execution tắt mặc định; kiểm tra allowlist, Docker network và quy trình phê duyệt trước khi bật.
