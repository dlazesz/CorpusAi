"""
Shared cryptographic hashing utilities for CorpusAI.

Provides canonical, streaming SHA-256 and MD5 operations with unified handling
for files and raw bytes to prevent redundant implementations and avoid memory
exhaustion on large archival packages or WARC records.
"""

import io
import queue
import threading
import hashlib
from hashlib import algorithms_guaranteed
from pathlib import Path
from typing import Sequence, Tuple, Union

DEFAULT_CHUNK_SIZE: int = 65536

# TODO update docstrings accordingly!

def hash_stream(
    stream,
    algorithms: Union[str, Sequence[str]],
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    multithreaded: bool = False,
) -> Tuple[list[str], int]:
    """
    Validate *chunk_size* once, then process an open binary stream in chunks,
    updating hash states in a single pass.
    Core streaming hash implementation.  Caller must have already validated
    *chunk_size*; this function does **not** call ``_validate_chunk_size``.

    Returns: (list_of_hexdigests, total_bytes_read)
    """
    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool):
        raise TypeError(f"chunk_size must be an integer, got {type(chunk_size).__name__}")
    if chunk_size <= 0:
        raise ValueError(f"chunk_size must be a positive integer, got {chunk_size}")

    if isinstance(algorithms, str):
        algo_list = [algorithms]
    else:
        algo_list = list(algorithms)

    algo_cleaned_list = [algo.strip().lower() for algo in algo_list]
    algo_cleaned_set = set(algo_cleaned_list)
    if not algo_cleaned_list:
        raise ValueError("At least one algorithm must be specified")
    # If algorithms is a subset of supported AND actually used algorithms
    if not (algorithms_guaranteed >= algo_cleaned_set <= {'sha256', 'md5'}):
        raise ValueError(f"Unsupported hashing algorithm: {algo_list!r}")

    if not multithreaded:
        hashers = [hashlib.new(name) for name in algo_cleaned_list]
        total_bytes = 0

        while chunk := stream.read(chunk_size):
            for h in hashers:
                h.update(chunk)
            total_bytes += len(chunk)

        return [h.hexdigest() for h in hashers], total_bytes
    else:
        hashers = {name: hashlib.new(name) for name in algorithms}
        queues = {name: queue.Queue(maxsize=16) for name in algorithms}

        err_event = threading.Event()
        worker_exc: list[Exception] = []

        def worker(name: str) -> None:
            q = queues[name]
            hasher = hashers[name]

            while not err_event.is_set():
                try:
                    curr_chunk = q.get(timeout=0.2)
                except queue.Empty:
                    continue

                try:
                    if curr_chunk is None:
                        break
                    hasher.update(curr_chunk)
                except Exception as e:
                    worker_exc.append(e)
                    err_event.set()
                finally:
                    q.task_done()

        def safe_put(q: queue.Queue, item) -> None:
            while not err_event.is_set():
                try:
                    q.put(item, timeout=0.2)
                    return
                except queue.Full:
                    continue

        threads = [threading.Thread(target=worker, args=(name,), daemon=True) for name in algorithms]

        for t in threads:
            t.start()

        total_bytes = 0

        try:
            while not err_event.is_set():
                chunk = stream.read(chunk_size)
                if not chunk:
                    break

                total_bytes += len(chunk)

                for q in queues.values():
                    safe_put(q, chunk)

        finally:
            if not err_event.is_set():
                for q in queues.values():
                    safe_put(q, None)

            for t in threads:
                t.join()

        if worker_exc:
            raise worker_exc[0]

        return [h.hexdigest() for h in hashers.values()], total_bytes


# TODO instead of sha256_file(), md5_file() and compute_file_md5_and_sha256()
def hash_file(
    file_path: Union[str, Path],
    algorithms: Union[str, Sequence[str]],
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    multithreaded: bool = False,
) -> Tuple[list[str], int]:
    """
    Validate chunk_size, open file, and compute digests and byte count in a single pass.
    """
    with open(file_path, "rb") as fh:
        return hash_stream(fh, algorithms, chunk_size, multithreaded)


# TODO use instead of sha256_bytes() and md5_bytes()
def hash_bytes(
    data: bytes,
    algorithms: Union[str, Sequence[str]],
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    multithreaded: bool = False,
) -> Tuple[list[str], int]:
    """Compute the hexadecimal digest of bytes for a supported algorithm."""
    with io.BytesIO(data) as stream:
        return hash_stream(stream, algorithms, chunk_size, multithreaded)
