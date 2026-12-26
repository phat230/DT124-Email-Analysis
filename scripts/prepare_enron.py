import argparse
from pathlib import Path

from dt124.dataset import prepare_dataset

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("--output", type=Path, default=Path("data/processed"))
    parser.add_argument("--max-messages", type=int)
    args = parser.parse_args()
    print(prepare_dataset(args.source, args.output, max_messages=args.max_messages))
