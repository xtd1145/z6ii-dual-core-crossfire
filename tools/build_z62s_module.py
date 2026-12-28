"""Build only the SD-card worker. No host or ROM outputs."""
from build_z62s import build_worker, find_zig


if __name__ == "__main__":
    build_worker(find_zig())
