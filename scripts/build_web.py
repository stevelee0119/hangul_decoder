#!/usr/bin/env python3
"""web/template.html 과 web/*.js 를 합쳐 단일 파일 web/index.html 을 빌드한다.

외부 라이브러리(CryptoJS, aes-js, pako, JSZip)는 기존 web/index.html 의 앞 4개
<script> 블록에서 그대로 보존한다.

실행: python3 scripts/build_web.py
"""
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "web")
APP_FILES = [
    "hwp_ole.js",
    "hwp_crypto.js",
    "hwp_timeline.js",
    "ko_dict.js",
    "juno_wasm.js",
    "worker_src.js",
    "app.js",
]


def _read(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def _extract_vendor_scripts(index_html):
    scripts = re.findall(r"<script>.*?</script>", index_html, flags=re.S)
    if len(scripts) < 4:
        raise RuntimeError("기존 web/index.html 에서 벤더 스크립트 4개를 찾지 못했습니다.")
    return scripts[:4]


def _build_worker_src(pako_script):
    pako_body = re.sub(r"^<script>|</script>$", "", pako_script, flags=re.S)
    logic = _read(os.path.join(WEB, "worker_logic.js"))
    src = "window.JUNO_WORKER_SRC=" + json.dumps(pako_body + "\n" + logic, ensure_ascii=False) + ";"
    with open(os.path.join(WEB, "worker_src.js"), "w", encoding="utf-8") as f:
        f.write(src)


def build():
    index_path = os.path.join(WEB, "index.html")
    template = _read(os.path.join(WEB, "template.html"))
    vendors = _extract_vendor_scripts(_read(index_path))
    _build_worker_src(vendors[2])  # vendors[2] == pako

    libs_block = "\n".join(vendors)
    app_block = "\n".join(
        "<script>\n" + _read(os.path.join(WEB, name)) + "\n</script>"
        for name in APP_FILES
    )
    if "<!--LIBS-->" not in template or "<!--APP-->" not in template:
        raise RuntimeError("web/template.html 에 <!--LIBS--> 또는 <!--APP--> 표시가 없습니다.")
    out = template.replace("<!--LIBS-->", libs_block, 1).replace("<!--APP-->", app_block, 1)
    with open(index_path, "w", encoding="utf-8") as f:
        f.write(out)
    print("Built %s (%d bytes)" % (index_path, len(out.encode("utf-8"))))


if __name__ == "__main__":
    build()
