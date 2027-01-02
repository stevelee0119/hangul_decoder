#!/usr/bin/env python3
"""HWP/HWPX 열기암호 복구 — 데스크톱 GUI (Tkinter, 표준 라이브러리).

브라우저 없이 설치형으로 실행하며, 네이티브 엔진(C+AES-NI·멀티코어)으로 풀 성능.
  실행: python hwp_recover_gui.py
  가속: native/libjuno.so 가 있으면 PC junorouse 가 수십 배 빨라집니다.
        (빌드: cd native && gcc -O3 -march=native -maes -shared -fPIC -o libjuno.so juno.c)
"""
import os
import sys
import threading
import itertools
import queue

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hwp_recover as E
import hwp_timeline


def extract_auto_hints(path, target=None):
    """파일명·OLE 요약정보·_LinkDoc 로그온명에서 자동 힌트 추출."""
    hints = list(E._file_hints(path))
    if target is not None:
        hints += E._summary_hints(target)
        users, _ = E._doc_meta(target)
        hints += users
    return list(dict.fromkeys(h for h in hints if h))


def build_candidates(hints, target=None, path=None):
    """문서 정보(로그온명·날짜) 소량 후보 → 힌트(+메타데이터) 패턴 조합 → 자동 탐색 순."""
    users, dates = E._doc_meta(target) if target is not None else ([], [])
    gens = []
    if users or dates:
        gens.append(E.gen_doc_meta(users, dates))
    total = None
    words = [w for w in (hints or "").replace(",", " ").split() if w]
    if path:
        for h in extract_auto_hints(path, target):
            if h not in words:
                words.append(h)
    if words:
        gens.append(E.gen_words(words))
    gens.append(E.gen_auto())
    return itertools.chain(*gens), total


class App:
    def __init__(self, root):
        self.root = root
        root.title("HWP · HWPX 암호 복구")
        root.geometry("680x620")
        self.files = []
        self.found = {}
        self.stop_event = threading.Event()
        self.worker = None
        self.q = queue.Queue()
        self._build_ui()
        self.root.after(100, self._drain)

    def _build_ui(self):
        pad = {"padx": 10, "pady": 6}
        top = ttk.Frame(self.root)
        top.pack(fill="x", **pad)
        ttk.Label(top, text="HWP · HWPX 열기암호 복구", font=("", 14, "bold")).pack(side="left")
        accel = "C가속 ON" if E._JUNO is not None else "C가속 OFF(순수파이썬)"
        ttk.Label(top, text=accel, foreground=("green" if E._JUNO else "gray")).pack(side="right")

        fr = ttk.LabelFrame(self.root, text="파일")
        fr.pack(fill="x", **pad)
        self.filelbl = ttk.Label(fr, text="선택된 파일 없음", wraplength=560)
        self.filelbl.pack(side="left", padx=8, pady=8)
        ttk.Button(fr, text="파일 선택…", command=self.pick).pack(side="right", padx=8)

        hr = ttk.LabelFrame(self.root, text="힌트(선택) — 파일명·메타데이터에서 자동 추출되며 직접 수정 가능")
        hr.pack(fill="x", **pad)
        self.hint = tk.Text(hr, height=3)
        self.hint.pack(fill="x", padx=8, pady=8)

        mr = ttk.LabelFrame(self.root, text="아는 암호 바로 적용(선택)")
        mr.pack(fill="x", **pad)
        self.manual_pw = ttk.Entry(mr, show="*")
        self.manual_pw.pack(side="left", fill="x", expand=True, padx=8, pady=6)
        self.manual_pw.bind("<Return>", lambda _e: self.apply_manual())
        ttk.Button(mr, text="암호 적용", command=self.apply_manual).pack(side="right", padx=8, pady=6)

        br = ttk.Frame(self.root)
        br.pack(fill="x", **pad)
        self.startbtn = ttk.Button(br, text="암호 찾기 시작", command=self.start)
        self.startbtn.pack(side="left")
        self.stopbtn = ttk.Button(br, text="중지", command=self.stop, state="disabled")
        self.stopbtn.pack(side="left", padx=6)
        self.savebtn = ttk.Button(br, text="복호화 파일 저장", command=self.save, state="disabled")
        self.savebtn.pack(side="right")
        self.copybtn = ttk.Button(br, text="암호 복사", command=self.copy_pw, state="disabled")
        self.copybtn.pack(side="right", padx=6)
        ttk.Button(br, text="타임라인 저장", command=self.save_timeline).pack(side="right")

        self.bar = ttk.Progressbar(self.root, mode="determinate", maximum=100)
        self.bar.pack(fill="x", **pad)
        self.status = ttk.Label(self.root, text="파일을 선택하고 '암호 찾기 시작'을 누르세요.", wraplength=640)
        self.status.pack(fill="x", **pad)

        rr = ttk.LabelFrame(self.root, text="결과")
        rr.pack(fill="both", expand=True, **pad)
        self.result = tk.Text(rr, height=8, state="disabled")
        self.result.pack(fill="both", expand=True, padx=8, pady=8)

    # ---- 동작 ----
    def pick(self):
        fs = filedialog.askopenfilenames(
            title="HWP/HWPX 파일 선택",
            filetypes=[("HWP/HWPX", "*.hwp *.hwpx"), ("모든 파일", "*.*")])
        if fs:
            self.files = list(fs)
            self.filelbl.config(text="%d개: %s" % (len(fs), ", ".join(os.path.basename(f) for f in fs)))
            self._reset_results()
            self._merge_auto_hints(self.files)

    def _merge_auto_hints(self, paths):
        existing = [w for w in self.hint.get("1.0", "end").strip().replace(",", " ").split() if w]
        seen = {w.lower() for w in existing}
        added = []
        for path in paths:
            hints = list(E._file_hints(path))
            try:
                with E.open_target(path) as target:
                    hints = extract_auto_hints(path, target)
            except Exception:
                pass
            for h in hints:
                if h.lower() not in seen:
                    seen.add(h.lower())
                    existing.append(h)
                    added.append(h)
        if added:
            self.hint.delete("1.0", "end")
            self.hint.insert("1.0", ", ".join(existing))
            self.status.config(text="자동 힌트 추출: " + ", ".join(added[:8]) + (" …" if len(added) > 8 else ""))

    def _reset_results(self):
        self.found = {}  # path -> pw
        self.result.config(state="normal"); self.result.delete("1.0", "end"); self.result.config(state="disabled")
        self.savebtn.config(state="disabled")
        self.copybtn.config(state="disabled")

    def apply_manual(self):
        if not self.files:
            messagebox.showwarning("안내", "먼저 파일을 선택하세요."); return
        pw = self.manual_pw.get()
        if not pw:
            messagebox.showwarning("안내", "적용할 암호를 입력하세요."); return
        unlocked = 0
        for path in self.files:
            if path in self.found:
                continue
            name = os.path.basename(path)
            try:
                with E.open_target(path) as target:
                    if target.verify(pw, target.verify_params()):
                        self.found[path] = pw
                        self._append("✅ [%s] 암호: %s   (수동 입력)" % (name, pw))
                        unlocked += 1
            except Exception:
                pass
        if unlocked:
            self.savebtn.config(state="normal")
            self.copybtn.config(state="normal")
            self.status.config(text="수동 암호로 %d개 파일 해제됨." % unlocked)
        else:
            self.status.config(text="이 암호로 열리는 잠긴 파일이 없습니다.")

    def copy_pw(self):
        pws = list(dict.fromkeys(self.found.values()))
        if not pws:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(pws))
        self.status.config(text="암호 복사됨: " + ", ".join(pws))

    def start(self):
        if not self.files:
            messagebox.showwarning("안내", "먼저 파일을 선택하세요."); return
        if self.worker and self.worker.is_alive():
            return
        self._reset_results()
        self.stop_event.clear()
        self.startbtn.config(state="disabled"); self.stopbtn.config(state="normal")
        hints = self.hint.get("1.0", "end").strip()
        self.worker = threading.Thread(target=self._run, args=(list(self.files), hints), daemon=True)
        self.worker.start()

    def stop(self):
        self.stop_event.set()
        self.q.put(("status", "중지 중…"))

    def _run(self, files, hints):
        for path in files:
            if self.stop_event.is_set():
                break
            name = os.path.basename(path)
            self.q.put(("status", "[%s] 분석 중…" % name))
            try:
                target = E.open_target(path)
            except Exception as ex:
                self.q.put(("line", "[%s] 열 수 없음: %s" % (name, ex)))
                continue
            with target:
                fmt = getattr(target, "format_name", "?")
                # 이미 찾은 암호 먼저 시도 (같은 업무 문서는 암호 공유 가능성)
                vp = target.verify_params()
                for pw in list(dict.fromkeys(self.found.values())):
                    try:
                        if target.verify(pw, vp):
                            self.found[path] = pw
                            self.q.put(("found", (name, pw, "기존 암호 재사용")))
                            break
                    except Exception:
                        pass
                if path in self.found:
                    continue
                cands, total = build_candidates(hints, target, path=path)

                def cb(tried, total, rate, _name=name, _fmt=fmt):
                    pct = (" · %.1f%%" % (100.0 * tried / total)) if total else ""
                    self.q.put(("progress", (tried, total)))
                    self.q.put(("status", "[%s · %s] %s개 시도%s · %s개/초" %
                                (_name, _fmt, format(tried, ","), pct, format(int(rate), ","))))

                found, tried, dt, rate = E.run_attack(
                    target, cands, total=total, progress_cb=cb, stop_event=self.stop_event)
                if found:
                    self.found[path] = found
                    self.q.put(("found", (name, found, "%s · %d개 시도 · %.0f초" % (fmt, tried, dt))))
                elif not self.stop_event.is_set():
                    self.q.put(("line", "[%s] 자동 탐색으로 못 찾음 (힌트를 넣어보세요)." % name))
        self.q.put(("done", None))

    def save(self):
        if not getattr(self, "found", None):
            return
        outdir = filedialog.askdirectory(title="복호화 파일을 저장할 폴더")
        if not outdir:
            return
        ok = 0; fail = []
        for path, pw in self.found.items():
            name = os.path.basename(path)
            base, ext = os.path.splitext(name)
            out = os.path.join(outdir, base + "_복호화" + ext)
            try:
                with E.open_target(path) as target:
                    target.decrypt_to(pw, out)
                ok += 1
            except Exception as ex:
                fail.append("%s: %s" % (name, ex))
        msg = "%d개 저장 완료." % ok
        if fail:
            msg += "\n일부 실패(암호로 한컴에서 직접 여는 것을 권장):\n" + "\n".join(fail)
        messagebox.showinfo("저장", msg)

    def save_timeline(self):
        """선택한 .hwp 안의 시각을 CSV 로 저장. 암호를 찾은 파일은 본문 항목까지 포함한다."""
        targets = [f for f in self.files if f.lower().endswith(".hwp")]
        if not targets:
            messagebox.showwarning("안내", "먼저 .hwp 파일을 선택하세요. (.hwpx 는 지원하지 않습니다)"); return
        outdir = filedialog.askdirectory(title="타임라인 CSV를 저장할 폴더")
        if not outdir:
            return
        found = getattr(self, "found", {})
        full = basic = 0; fail = []
        for path in targets:
            name = os.path.basename(path)
            try:
                rep = hwp_timeline.from_file(path, found.get(path))
                hwp_timeline.write_csv(rep, os.path.join(outdir, os.path.splitext(name)[0] + "_타임라인.csv"))
                if any("암호가 해제되지 않아" in n for n in rep["notes"]):
                    basic += 1
                else:
                    full += 1
            except Exception as ex:
                fail.append("%s: %s" % (name, ex))
        msg = "%d개 저장 완료." % (full + basic)
        if basic:
            msg += "\n%d개는 암호를 찾기 전이라 본문 항목(개체번호·메모·변경 추적)이 빠졌습니다." % basic
        if fail:
            msg += "\n실패:\n" + "\n".join(fail)
        messagebox.showinfo("타임라인", msg)

    # ---- 큐 소비(메인스레드에서 UI 갱신) ----
    def _drain(self):
        try:
            while True:
                kind, data = self.q.get_nowait()
                if kind == "status":
                    self.status.config(text=data)
                elif kind == "progress":
                    tried, total = data
                    if total:
                        self.bar.config(mode="determinate", maximum=total, value=tried)
                    else:
                        self.bar.config(mode="indeterminate"); self.bar.step(5)
                elif kind == "found":
                    name, pw, info = data
                    self._append("✅ [%s] 암호: %s   (%s)" % (name, pw, info))
                    self.savebtn.config(state="normal")
                    self.copybtn.config(state="normal")
                elif kind == "line":
                    self._append(data)
                elif kind == "done":
                    self.startbtn.config(state="normal"); self.stopbtn.config(state="disabled")
                    self.bar.config(mode="determinate", value=0)
                    if not self.status.cget("text").startswith("완료"):
                        self.status.config(text="완료.")
        except queue.Empty:
            pass
        self.root.after(100, self._drain)

    def _append(self, s):
        self.result.config(state="normal"); self.result.insert("end", s + "\n"); self.result.see("end"); self.result.config(state="disabled")


def main():
    root = tk.Tk()
    try:
        ttk.Style().theme_use("clam")
    except Exception:
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()  # Windows/PyInstaller 멀티프로세싱 안전장치
    main()
