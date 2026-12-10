---
paths:
  - "src/osint/media/**"
---

## Media

- **`media/image.py`:**
  - EXIF: camera, original time, GPS. GPS or camera details open a `media_metadata`
    review item.
  - OCR through the `vision` role (`LocalLLM.chat_json(images=...)`), for images and for
    PDF pages without a text layer (up to `media.max_ocr_pages`).
  - OCR documents get parser `ocr:...` and `meta.ocr.machine_read = true`.
  - OCR runs as a separate `ocr` task, after text extraction (see Pipeline).
- **`media/transcribe.py`:** faster-whisper for YouTube videos that have no captions.
  Audio is decoded through Chromium, because PyAV is blocked.
- **Telegram photos** are captured as `telegram:<post>:photoN` and OCRed.
