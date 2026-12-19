from dataclasses import dataclass
import math
from pathlib import Path
import re


@dataclass(frozen=True)
class RunbookChunk:
    doc_id: str
    title: str
    service: str
    content: str
    score: float = 0.0


def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9_.-]+", (text or "").lower())


class HybridRunbookRetriever:
    """CPU-only, zero-GPU retriever using BM25-style scoring + service/keyword boost."""

    def __init__(self, chunks: list[RunbookChunk] | None = None, k1: float = 1.5, b: float = 0.75) -> None:
        self.chunks: list[RunbookChunk] = chunks or []
        self.k1 = k1
        self.b = b
        self._doc_tokens: list[list[str]] = []
        self._idf: dict[str, float] = {}
        self._avg_dl: float = 1.0
        self._rebuild_index()

    def _rebuild_index(self) -> None:
        self._doc_tokens = [_tokenize(f"{c.title} {c.service} {c.content}") for c in self.chunks]
        n_docs = len(self._doc_tokens)
        if n_docs == 0:
            self._idf = {}
            self._avg_dl = 1.0
            return

        self._avg_dl = sum(len(t) for t in self._doc_tokens) / n_docs
        df: dict[str, int] = {}
        for tokens in self._doc_tokens:
            for term in set(tokens):
                df[term] = df.get(term, 0) + 1

        self._idf = {
            term: math.log(1.0 + (n_docs - freq + 0.5) / (freq + 0.5))
            for term, freq in df.items()
        }

    @classmethod
    def from_directory(cls, directory: str | Path) -> "HybridRunbookRetriever":
        base = Path(directory)
        chunks: list[RunbookChunk] = []
        if base.exists():
            for path in sorted(base.glob("*.md")):
                text = path.read_text(encoding="utf-8")
                lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
                title = lines[0].lstrip("# ").strip() if lines else path.stem
                service = "general"
                for ln in lines[:4]:
                    if ln.lower().startswith("service:"):
                        service = ln.split(":", 1)[1].strip().lower()
                        break
                chunks.append(
                    RunbookChunk(
                        doc_id=path.stem,
                        title=title,
                        service=service,
                        content=text,
                    )
                )
        return cls(chunks=chunks)

    def search(self, query: str, *, service: str | None = None, top_k: int = 3) -> list[RunbookChunk]:
        if not self.chunks:
            return []

        q_tokens = _tokenize(query)
        svc_norm = (service or "").strip().lower()
        scored: list[RunbookChunk] = []

        for chunk, tokens in zip(self.chunks, self._doc_tokens):
            dl = max(len(tokens), 1)
            tf_map: dict[str, int] = {}
            for tok in tokens:
                tf_map[tok] = tf_map.get(tok, 0) + 1

            bm25 = 0.0
            for qt in q_tokens:
                tf = tf_map.get(qt, 0)
                if tf == 0:
                    continue
                idf = self._idf.get(qt, 0.0)
                denom = tf + self.k1 * (1.0 - self.b + self.b * (dl / self._avg_dl))
                bm25 += idf * ((tf * (self.k1 + 1.0)) / denom)

            # Exact phrase / service boost for deterministic incident matching
            boost = 0.0
            if svc_norm and chunk.service.lower() == svc_norm:
                boost += 1.5
            if query.strip() and query.strip().lower() in chunk.content.lower():
                boost += 0.75

            scored.append(
                RunbookChunk(
                    doc_id=chunk.doc_id,
                    title=chunk.title,
                    service=chunk.service,
                    content=chunk.content,
                    score=round(bm25 + boost, 4),
                )
            )

        scored.sort(key=lambda item: item.score, reverse=True)
        return scored[:top_k]