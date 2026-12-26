from pathlib import Path

from dt124.dataset import download_enron

if __name__ == "__main__":
    print(download_enron(Path("data/raw/enron_mail_20150507.tar.gz")))
