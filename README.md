# Local AI Security Copilot

Local AI Security Copilot là ứng dụng FastAPI hỗ trợ tư vấn an ninh mạng bằng Ollama, kết hợp policy engine, BM25 và ChromaDB RAG.

## Công nghệ

- Python 3.12 và FastAPI
- Ollama: `qwen2.5:7b` cho chat và `bge-m3` cho embedding
- BM25 cho tìm kiếm từ khóa
- ChromaDB cho tìm kiếm vector ngữ nghĩa
- JSON Lines cho audit log
- Tool Router recommend-only bằng LangChain tool calling; Nmap và log triage qua HITL


## Yêu cầu

- Linux hoặc WSL 2
- Python 3.12+
- Ollama đang chạy
- Thư mục `knowledge_base/` chứa tài liệu Markdown

## Clone dự án

```bash
git clone https://github.com/DangHung845/local-ai-security-copilot.git
cd local-ai-security-copilot
```

## Cài Ollama

Cài Ollama, sau đó tải mô hình:

```bash
ollama pull qwen2.5:7b
ollama pull bge-m3
```

Kiểm tra Ollama:

```bash
curl http://localhost:11434/api/tags
```

Nếu Ollama chạy trên Windows host trong WSL, đặt địa chỉ Windows host trong `.env`, ví dụ:

```dotenv
OLLAMA_BASE_URL=http://172.23.128.1:11434
```

## Cài backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

Tạo cấu hình:

```bash
cp .env.example .env
```

Cấu hình RAG mặc định:

```dotenv
RAG_ENABLED=true
RAG_INDEX_PATH=data/rag_index.json
RAG_EMBED_MODEL=bge-m3
RAG_EMBED_QUERY_PREFIX=
RAG_EMBED_DOC_PREFIX=
RAG_EMBED_KEEP_ALIVE=30m
RAG_EMBED_NUM_GPU=
RAG_USE_EMBEDDINGS=true
RAG_TOP_K=4
RAG_MIN_SEMANTIC=0.5
RAG_MIN_COVERAGE=0.3
RAG_CANDIDATE_POOL=50
RAG_MAX_PER_SOURCE=2
RAG_CHROMA_DIR=data/chroma
RAG_CHROMA_COLLECTION=security_knowledge
```

## Thêm tài liệu

Đặt các tài liệu Markdown trong `knowledge_base/`:

```text
knowledge_base/
└── owasp/
    ├── SQL_Injection_Prevention_Cheat_Sheet.md
    └── Cross_Site_Scripting_Prevention_Cheat_Sheet.md
```

Mỗi tài liệu nên có tiêu đề Markdown để chunker giữ đúng heading làm ngữ cảnh.

## Tạo RAG index

Chạy ingest sau khi clone hoặc khi thay đổi knowledge base:

```bash
cd backend
source .venv/bin/activate
python scripts/ingest.py
```

Script đọc toàn bộ file `.md`, tạo chunk BM25 và embedding bằng `bge-m3`.

Script tạo dữ liệu local:

- `backend/data/rag_index.json`: chunk và BM25 index
- `backend/data/chroma/`: vector và metadata ChromaDB

Hai thư mục này được sinh tự động và không cần commit.

Có thể truyền tùy chọn:

```bash
python scripts/ingest.py \
  --knowledge-dir ../knowledge_base \
  --index data/rag_index.json \
  --chroma-dir data/chroma \
  --collection security_knowledge \
  --ollama-url http://localhost:11434 \
  --embed-model bge-m3
```

## Chạy backend

```bash
cd backend
source .venv/bin/activate
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Địa chỉ:

- Health: http://localhost:8000/health
- Swagger: http://localhost:8000/docs
- Chat: `POST http://localhost:8000/api/v1/chat`
- Tool recommendation: `POST http://localhost:8000/api/v1/tools/recommend`
- Detection upload: `POST http://localhost:8000/api/v1/detection/analyze`

Kiểm tra:

```bash
curl http://localhost:8000/health
```

Gửi câu hỏi:

```bash
curl -X POST http://localhost:8000/api/v1/chat \
  -H "Content-Type: application/json" \
  -d '{"prompt":"OWASP khuyến nghị cách nào để phòng chống SQL injection?"}'
```

## Tool Router và HITL

Tool Router dùng `ChatOllama` từ LangChain để chọn một trong hai tool: `nmap_service_scan` hoặc
`log_triage`. Model chỉ trả về tool call; API không gọi tool ở bước đề xuất. Nmap chỉ nhận target
khớp chính xác `TOOL_ROUTER_LAB_TARGETS`; `log_triage` chỉ phân tích đoạn log người dùng dán
trong chat sau nhãn `log:` và không đọc file từ host. Thực thi tool cần bật
`TOOL_ROUTER_EXECUTION_ENABLED=true`.

Tool selector và bước phân tích nhận trích đoạn liên quan từ các man page có sẵn trong
`knowledge_base/man_pages/` (`nmap.md` cho Nmap, `journalctl.md` cho log). Response trả về
`manual_sources` để truy vết tài liệu. Man page chỉ cung cấp ngữ cảnh; command vẫn được tạo từ
tham số cố định trong code.

Thứ tự xử lý trong chat là **Policy → RAG → Local LLM có tool schemas → Tool Router → HITL → sandbox**.
Tool Router chỉ kiểm tra tool call mà LLM trả về sau khi đã có ngữ cảnh RAG; nó không gọi LLM
để chọn tool ở bước trước RAG. Sandbox chỉ chạy khi người dùng phê duyệt.

Trước khi bật Nmap, tạo Docker network cho lab với `--internal` và kết nối target lab vào
network đó. API kiểm tra `Internal=true` ở mỗi lần Nmap chạy; scanner chạy trong container
read-only, không có capability Linux, giới hạn CPU/bộ nhớ/thời gian. Nmap chỉ probe target
allowlist và có thể tạo log phía dịch vụ. Log triage chạy trong container riêng với `--network none`,
filesystem read-only, không mount file/volume; log được truyền qua stdin. Dựng image cục bộ trước:

```bash
docker build --pull -t local-ai-security-logtriage:1 \
  -f backend/tool_sandbox/Dockerfile backend/tool_sandbox
```

Runtime dùng `--pull=never`. Đặt image Nmap đã kiểm tra qua `TOOL_ROUTER_NMAP_IMAGE` và image
log triage qua `TOOL_ROUTER_LOG_TRIAGE_IMAGE`; nên pin image scanner theo digest khi triển khai.

Luồng chính bắt đầu từ `/api/v1/chat`: yêu cầu quét phải nêu một target được allowlist và ý định
quét rõ ràng. Chat trả `tool_recommendation` cùng lệnh, tool được chọn và `request_id`; người dùng
kiểm tra rồi POST `{"approved":true}` tới `/api/v1/tools/{request_id}/approval`. Từ chối bằng
`{"approved":false}`. Sau khi tool chạy, response approval gồm output triage/scan và `analysis`
do Local LLM sinh từ kết quả đó. Nội dung log gốc không được ghi vào audit log. Mã phê duyệt có
hạn 5 phút, dùng một lần và lưu trong bộ nhớ tiến trình;
khởi động lại API sẽ hủy các đề xuất đang chờ. Endpoint `/api/v1/tools/recommend` vẫn có thể dùng
riêng để lấy recommendation.

Ví dụ đề xuất:

```bash
curl -X POST http://localhost:8000/api/v1/tools/recommend \
  -H 'Content-Type: application/json' \
  -d '{"target":"172.28.0.10","purpose":"Kiểm kê dịch vụ trên máy lab được ủy quyền"}'
```

Hoặc bắt đầu cùng luồng từ chat:

```bash
curl -X POST http://localhost:8000/api/v1/chat \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"Quét dịch vụ trên máy lab 172.28.0.10 và phân tích kết quả"}'
```

Phân tích log bằng cách gửi nội dung sau nhãn `log:`:

```bash
curl -X POST http://localhost:8000/api/v1/chat \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"Phân tích log này:\nlog: Failed password for invalid user admin from 10.0.0.8 port 4422 ssh2"}'
```

Cài thêm `langchain` và `langchain-ollama` trong `requirements.txt`. Ollama model phải hỗ trợ
tool calling (ví dụ `qwen2.5:7b`); nếu model không trả về đúng một tool call được khai báo,
API báo lỗi và không tạo yêu cầu chờ duyệt.

## Detection API

`POST /api/v1/detection/analyze` nối các loader UNSW-NB15, CIC-IDS và synthetic UEBA với
baseline logistic regression trong backend. Gửi CSV có nhãn qua `multipart/form-data`; bỏ
`test_file` để API tự chia stratified 80/20, hoặc gửi thêm test CSV có nhãn để chấm theo split
riêng. Response gồm precision/recall/F1, PR-AUC (average precision), tỷ lệ tấn công và tối đa
100 dòng bị gắn cờ kèm xác suất. File không được lưu lại sau request, nội dung không được ghi vào audit log.

Ví dụ với synthetic UEBA:

```bash
cd backend
python detection/generate_synthetic_ueba.py --output data/synthetic_ueba.csv --rows 5000
curl -X POST http://localhost:8000/api/v1/detection/analyze \
  -F 'dataset=synthetic_ueba' \
  -F 'data_file=@data/synthetic_ueba.csv' \
  -F 'seed=42' \
  -F 'threshold=0.5'
```

Dataset phải là dữ liệu lab/benchmark được phép sử dụng. Endpoint giới hạn mỗi upload 256 MiB
và mỗi CSV 250.000 dòng; cài dependencies mới bằng `pip install -r requirements.txt`.

## Cập nhật knowledge base

Sau khi thêm, sửa hoặc xóa tài liệu Markdown, chạy lại ingest:

```bash
cd backend
source .venv/bin/activate
python scripts/ingest.py
```

## Chạy test

```bash
cd backend
source .venv/bin/activate
pytest -q
```

## Cấu trúc backend

```text
backend/
├── app/
│   ├── api/routes/chat.py
│   ├── core/
│   ├── models/
│   ├── policy/
│   ├── rag/
│   └── services/
├── scripts/ingest.py
├── tests/
└── requirements.txt
knowledge_base/
```

## Bảo mật

- Không commit `.env`, token hoặc khóa bí mật.
- Không commit `backend/data/rag_index.json` và `backend/data/chroma/`.
- Policy engine được chạy trước RAG để hạn chế yêu cầu tấn công.
- Chỉ đưa tài liệu được cấp phép vào knowledge base.

