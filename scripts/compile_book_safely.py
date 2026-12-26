#!/usr/bin/env python3
"""DeepTutor Safe Background Chapter Compiler.

Compiles book chapters sequentially with rate limiting, error backoff,
and automatic breaker recovery. Designed for unstable / low-concurrency LLM API keys.

Usage:
    python3 scripts/compile_book_safely.py [--book-id bk_xxx] [--delay 5.0] [--max-retries 3] [--force]
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("SafeCompiler")


def http_request(
    url: str, method: str = "GET", data: dict | None = None, timeout: float = 300.0
) -> dict:
    """Send HTTP JSON request using standard library urllib."""
    body_bytes = json.dumps(data).encode("utf-8") if data is not None else None
    headers = {"Content-Type": "application/json"} if body_bytes else {}
    req = Request(url, data=body_bytes, headers=headers, method=method)
    try:
        with urlopen(req, timeout=timeout) as resp:
            content = resp.read().decode("utf-8")
            return json.loads(content) if content else {}
    except HTTPError as e:
        error_body = e.read().decode("utf-8", errors="ignore")
        try:
            parsed = json.loads(error_body)
            detail = parsed.get("detail", error_body)
        except Exception:
            detail = error_body
        raise RuntimeError(f"HTTP {e.code} {e.reason}: {detail}") from e
    except URLError as e:
        raise RuntimeError(f"Connection error to {url}: {e.reason}") from e


def get_latest_book_id(api_base: str) -> str:
    """Fetch the most recent book id from the API."""
    data = http_request(f"{api_base}/api/books")
    books = data.get("books", [])
    if not books:
        raise ValueError("No books found in DeepTutor.")
    # Return the first book (ordered by updated_at descending)
    return books[0]["id"]


def ensure_book_unpaused(api_base: str, book_id: str) -> None:
    """If the book is paused (breaker tripped), resume it."""
    try:
        http_request(
            f"{api_base}/api/books/resume",
            method="POST",
            data={"book_id": book_id},
        )
        logger.info("Checked/resumed book status (cleared any breaker pause).")
    except Exception as e:
        logger.debug(f"Resume attempt notice: {e}")


def compile_single_page_with_retry(
    api_base: str,
    book_id: str,
    page_id: str,
    title: str,
    force: bool,
    max_retries: int,
) -> bool:
    """Compile one page, handling 409 pauses and transient errors with backoff."""
    for attempt in range(1, max_retries + 1):
        try:
            # 确保书籍未被意外熔断暂停
            ensure_book_unpaused(api_base, book_id)

            logger.info(
                f"--> [Attempt {attempt}/{max_retries}] Compiling page {page_id} ('{title}')..."
            )
            t0 = time.time()
            resp = http_request(
                f"{api_base}/api/books/compile-page",
                method="POST",
                data={"book_id": book_id, "page_id": page_id, "force": force},
                timeout=600.0,  # 允许充分的单章生成时间
            )
            elapsed = time.time() - t0

            page_data = resp.get("page", {})
            status = page_data.get("status", "unknown")
            blocks = page_data.get("blocks", [])
            ready_blocks = sum(1 for b in blocks if b.get("status") == "ready")

            logger.info(
                f"==> Page {page_id} completed in {elapsed:.1f}s | "
                f"Status: {status} | Blocks: {ready_blocks}/{len(blocks)} ready"
            )
            if status in ("ready", "partial"):
                return True
            else:
                logger.warning(
                    f"Page {page_id} finished with status '{status}' (error: {page_data.get('error')})"
                )

        except Exception as exc:
            logger.warning(
                f"Compile page {page_id} failed on attempt {attempt}: {exc}"
            )
            if attempt < max_retries:
                backoff = 6.0 * attempt
                logger.info(
                    f"Waiting {backoff:.1f}s before retry to cool down API quota..."
                )
                time.sleep(backoff)
            else:
                logger.error(
                    f"Page {page_id} ('{title}') failed after {max_retries} attempts."
                )
                return False

    return False


def main():
    parser = argparse.ArgumentParser(
        description="Safely compile DeepTutor book chapters with RPM protection."
    )
    parser.add_argument(
        "--book-id",
        type=str,
        default="",
        help="Target book id (e.g. bk_5fa1d72ffd). If omitted, picks the latest book.",
    )
    parser.add_argument(
        "--api-url",
        type=str,
        default="http://localhost:8001",
        help="DeepTutor backend base URL (default: http://localhost:8001)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=5.0,
        help="Cooldown delay in seconds between chapters (default: 5.0s, safe for RPM<=3)",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=3,
        help="Maximum retries per chapter on failure (default: 3)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force regenerate pages that are already READY",
    )

    args = parser.parse_args()
    api_base = args.api_url.rstrip("/")

    # 1. 检测 API 可达性
    logger.info(f"Connecting to DeepTutor API at {api_base}...")
    try:
        book_id = args.book_id or get_latest_book_id(api_base)
    except Exception as exc:
        logger.error(f"Failed to connect or fetch books: {exc}")
        logger.error("Please ensure the DeepTutor docker container is running.")
        sys.exit(1)

    logger.info(f"Selected Book ID: {book_id}")

    # 2. 读取大纲 (Spine)
    try:
        spine_resp = http_request(f"{api_base}/api/books/{book_id}/spine")
        spine = spine_resp.get("spine", {})
        chapters = spine.get("chapters", [])
    except Exception as exc:
        logger.error(f"Failed to fetch spine for book {book_id}: {exc}")
        sys.exit(1)

    if not chapters:
        logger.error("No chapters found in spine.")
        sys.exit(1)

    logger.info(
        f"Found {len(chapters)} chapters in spine. Beginning sequential compilation..."
    )
    print("=" * 70)

    # 3. 逐章单请求执行
    success_count = 0
    skipped_count = 0
    failed_count = 0

    # 先做一次解除暂停保证
    ensure_book_unpaused(api_base, book_id)

    for ch in chapters:
        order = ch.get("order", 0)
        title = ch.get("title", "(untitled)")
        page_ids = ch.get("page_ids", [])
        if not page_ids:
            continue

        page_id = page_ids[0]

        # 检查当前页面状态
        try:
            page_resp = http_request(
                f"{api_base}/api/books/{book_id}/pages/{page_id}"
            )
            page_data = page_resp.get("page", {})
            cur_status = page_data.get("status", "")
        except Exception:
            cur_status = "unknown"

        if cur_status == "ready" and not args.force:
            logger.info(
                f"Chapter {order:02d}: '{title}' ({page_id}) is already READY. [Skipped]"
            )
            skipped_count += 1
            continue

        logger.info(
            f"Processing Chapter {order:02d}: '{title}' ({page_id}) [Current: {cur_status}]"
        )

        ok = compile_single_page_with_retry(
            api_base=api_base,
            book_id=book_id,
            page_id=page_id,
            title=title,
            force=args.force,
            max_retries=args.max_retries,
        )

        if ok:
            success_count += 1
        else:
            failed_count += 1

        # 关键：章节间执行冷却休眠，避免 API 触发 RPM 限制
        if args.delay > 0:
            logger.info(
                f"Cooling down for {args.delay:.1f}s before next chapter to protect RPM quota..."
            )
            time.sleep(args.delay)

    print("=" * 70)
    logger.info(
        f"Compilation finished! Summary: {success_count} compiled, "
        f"{skipped_count} skipped (already ready), {failed_count} failed."
    )


if __name__ == "__main__":
    main()
