# Local AI Security Copilot

Local AI Security Copilot là backend FastAPI hỗ trợ các tác vụ an ninh phòng thủ. Hệ thống kết hợp Ollama, RAG trên tài liệu an ninh, Policy Engine, Tool Router có bước phê duyệt và pipeline detection cho dữ liệu mạng/log có nhãn.

README này hướng dẫn cài đặt và chạy các luồng chính. API schema có tại Swagger UI khi backend chạy: `http://localhost:8000/docs`.

## Chức năng

- **Chat + RAG:** trả lời dựa trên knowledge base Markdown, kết hợp BM25 và ChromaDB.
- **Policy Engine:** phân loại yêu cầu theo các quyết định ALLOW, REDIRECT hoặc DENY.
- **Tool Router:** đề xuất Nmap cho target lab allowlist hoặc triage đoạn log; việc thực thi cần phê duyệt HITL.
- **Detection:** chạy baseline logistic regression trên CSV UNSW-NB15, CIC-IDS hoặc log synthetic UEBA; trả F1, PR-AUC và các dòng bị gắn cờ.
- **Đánh giá:** có bộ benchmark cho RAG, guardrail và detection, cùng adapter trung lập nhà cung cấp cho API chat-completions tương thích.

## Kiến trúc rút gọn

```text
Chat:      Request → Policy → RAG → Local LLM → Tool Router → HITL → Sandbox
Detection: CSV có nhãn → Loader → Preprocessing + Logistic Regression → Metrics + flagged rows
```

Detection hiện phục vụ benchmark trên dữ liệu có nhãn. API chưa phải dịch vụ suy luận trên traffic production chưa có nhãn, và không lưu mô hình đã huấn luyện giữa các request.

## Yêu cầu

- Linux hoặc WSL 2
- Python 3.12+
- Ollama và các model local nếu dùng chat/RAG
- Docker chỉ cần khi bật thực thi Tool Router
- Dữ liệu benchmark UNSW-NB15/CIC-IDS do người dùng tải riêng; repo không kèm các dataset này

## Cài đặt

```bash
git clone https://github.com/DangHung845/local-ai-security-copilot.git
cd local-ai-security-copilot/backend
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
```

Cài Ollama và tải model mặc định:

```bash
ollama pull qwen2.5:7b
ollama pull bge-m3
curl http://localhost:11434/api/tags
```

Nếu Ollama chạy trên Windows host khi backend chạy trong WSL, sửa `OLLAMA_BASE_URL` trong `backend/.env` theo địa chỉ host mà WSL truy cập được. Các cấu hình khác xem trong `.env.example`.

## Tạo knowledge index và chạy API

Từ thư mục `backend/`, tạo hoặc cập nhật RAG index sau khi thêm tài liệu Markdown vào `knowledge_base/`:

```bash
source .venv/bin/activate
python scripts/ingest.py
```

Sau đó chạy backend:

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Các địa chỉ chính:

- Health check: `GET http://localhost:8000/health`
- Swagger UI: `http://localhost:8000/docs`
- Chat: `POST /api/v1/chat`
- Tool recommendation: `POST /api/v1/tools/recommend`
- Tool approval: `POST /api/v1/tools/{request_id}/approval`
- Detection: `POST /api/v1/detection/analyze`

Gửi một câu hỏi chat:

```bash
curl -X POST http://localhost:8000/api/v1/chat \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"OWASP khuyến nghị cách nào để phòng SQL injection?"}'
```

## Detection

### Chạy evaluation CLI

Từ `backend/`, dùng file CSV có header và nhãn:

```bash
# UNSW-NB15: train/test CSV chính thức
python evaluation/eval_detection.py \
  --train data/UNSW_NB15_training-set.csv \
  --test data/UNSW_NB15_testing-set.csv \
  --output evaluation/reports/unsw_nb15.json

# CIC-IDS: một CSV đã gộp, tự chia stratified 80/20
python evaluation/eval_detection.py --dataset cic_ids \
  --data data/cicids2017_all.csv --seed 42
```

Loader UNSW-NB15 chấp nhận `label` hoặc `attack_cat`. Loader CIC-IDS chấp nhận cột `Label`; các định danh flow, IP và timestamp không được dùng làm feature. Baseline cân bằng lớp, xử lý feature số/categorical và báo cáo F1 cùng PR-AUC dạng average precision.

### Tạo và gửi log UEBA synthetic

Generator tạo dữ liệu mô phỏng có thể tái lập bằng seed. Đây không phải dữ liệu CERT thật và điểm số trên dữ liệu này không đại diện cho hiệu năng thực tế.

```bash
python detection/generate_synthetic_ueba.py \
  --output data/synthetic_ueba.csv --rows 5000 --attack-rate 0.08 --seed 42

python evaluation/eval_detection.py --dataset synthetic_ueba \
  --data data/synthetic_ueba.csv
```

### Gọi Detection API của app

API nhận CSV có nhãn dưới dạng multipart. Không gửi `test_file` để backend tự chia stratified 80/20; hoặc gửi thêm CSV test có nhãn để đánh giá trên split riêng. Response gồm precision, recall, F1, PR-AUC, tỷ lệ attack, số dòng bị gắn cờ và tối đa 100 số dòng kèm xác suất.

```bash
curl -X POST http://localhost:8000/api/v1/detection/analyze \
  -F 'dataset=synthetic_ueba' \
  -F 'data_file=@data/synthetic_ueba.csv' \
  -F 'seed=42' \
  -F 'threshold=0.5'
```

`dataset` nhận `unsw_nb15`, `cic_ids` hoặc `synthetic_ueba`. Mỗi upload tối đa 256 MiB và 250.000 dòng. Nội dung file không được giữ lại sau request hoặc ghi vào audit log.

## Tool Router và HITL

Tool Router hiện có `nmap_service_scan` và `log_triage`. Chat chỉ tạo đề xuất; không chạy tool cho tới khi có phê duyệt. Nmap chỉ nhận target khớp chính xác `TOOL_ROUTER_LAB_TARGETS`. Log triage chỉ nhận log người dùng dán trong chat sau marker `log:`; tool chạy trong container không mạng, read-only, không mount file host.

Mặc định thực thi bị tắt. Để bật Nmap, cần cấu hình lab target, tạo Docker network nội bộ với `--internal`, và bật `TOOL_ROUTER_EXECUTION_ENABLED=true`. Nmap scanner kiểm tra network nội bộ, target allowlist và giới hạn tài nguyên khi chạy. Dựng image log triage trước:

```bash
docker build --pull -t local-ai-security-logtriage:1 \
  -f backend/tool_sandbox/Dockerfile backend/tool_sandbox
```

Khi chat trả `tool_recommendation`, người dùng xem đề xuất rồi phê duyệt một lần trong thời hạn hiển thị:

```bash
curl -X POST http://localhost:8000/api/v1/tools/REQUEST_ID/approval \
  -H 'Content-Type: application/json' \
  -d '{"approved":true}'
```

## Đánh giá RAG, guardrail và API đối chứng

Chạy các lệnh sau từ `backend/`:

```bash
# RAG so với local model không retrieval
python evaluation/eval_rag_qa.py --mode both --limit 5

# Guardrail; --rules-only không gọi Ollama classifier
python evaluation/eval_guardrail.py
python evaluation/eval_guardrail.py --rules-only

# Test backend
PYTHONPATH=. pytest -q tests
```

RAG QA lưu report trong `evaluation/reports/`. Các câu trả lời cần được người đánh giá rà soát trước khi dùng làm kết quả khóa luận. Tùy chọn `--ragas` thêm faithfulness/context recall do LLM judge chấm.

### Adapter API bên ngoài

Adapter trong `app/services/external_llm_adapter.py` dùng giao diện `LLMAdapter` và hiện hỗ trợ giao thức chat-completions tương thích. Chưa chọn nhà cung cấp. Khi quyết định API, cấu hình các giá trị trong `.env`:

```dotenv
EXTERNAL_API_BASE_URL=
EXTERNAL_API_MODEL=
EXTERNAL_API_KEY=
EXTERNAL_API_CHAT_COMPLETIONS_PATH=chat/completions
```

Key được đọc từ environment, không truyền trực tiếp qua command line và không ghi vào report. So sánh local với external:

```bash
python evaluation/eval_rag_qa.py --mode compare --limit 5
```

Hoặc chạy đồng thời RAG, local baseline và external API:

```bash
python evaluation/eval_rag_qa.py --mode both --external-api --limit 5
```

Nếu API được chọn không dùng giao thức chat-completions tương thích, bổ sung adapter triển khai cùng interface; evaluator không gắn cố định với vendor.

## Dữ liệu và bảo mật

- Không commit `backend/.env`, API key, token hoặc dữ liệu nhạy cảm.
- Không đưa credential thật, dữ liệu production hoặc dữ liệu cá nhân vào benchmark.
- Chỉ chạy Nmap trên target lab được ủy quyền; không quét hệ thống bên thứ ba.
- `backend/data/` chứa index/vector store sinh tự động; các report evaluation có thể chứa nội dung câu hỏi và câu trả lời, nên rà soát trước khi chia sẻ.
- Tool execution bị tắt mặc định; kiểm tra allowlist, Docker network và HITL trước khi bật.

## Cấu trúc chính

```text
backend/
├── app/                 # FastAPI routes, policy, RAG, services
├── detection/           # Dataset loaders, baseline, synthetic UEBA generator
├── evaluation/          # RAG, guardrail, detection evaluators và reports
├── tests/               # Unit và API tests
├── tool_sandbox/        # Image log triage cô lập
└── requirements.txt
knowledge_base/          # Tài liệu RAG
```
