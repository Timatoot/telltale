import codecs
import os

BASE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')


def read_document(name: str, opener=codecs.open) -> str:
    full_path = os.path.join(BASE_DIR, name)
    with opener(full_path, 'r', encoding='utf-8') as handle:
        return handle.read()
