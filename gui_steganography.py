import sys, os, traceback
from PyQt6.QtCore import Qt, QObject, pyqtSignal, QRunnable, QThreadPool
from PyQt6.QtGui import QIcon
from PyQt6.QtWidgets import (
    QApplication, QWidget, QTabWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QTextEdit, QPushButton, QFileDialog, QMessageBox,
    QProgressBar, QCheckBox
)

# ---- Your modules ----
from encryption_handler import encrypt_message, decrypt_message
from steganography_image import encode_image, decode_image
from steganography_audio import encode_audio, decode_audio
from steganography_video import encode_video, decode_video
from steganography_text import encode_text, decode_text
from steganography_network import send_covert_message, sniff_covert_message


# ------------------ Threading helpers ------------------
class WorkerSignals(QObject):
    progress = pyqtSignal(int)
    result = pyqtSignal(object)
    error = pyqtSignal(str)


class Worker(QRunnable):
    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()

    def run(self):
        try:
            res = self.fn(self.signals, *self.args, **self.kwargs)
            self.signals.result.emit(res)
        except Exception as e:
            tb = traceback.format_exc()
            self.signals.error.emit(f"{e}\n{tb}")


# ------------------ UI Tabs ------------------
class StegoTab(QWidget):
    def __init__(self, media_type):
        super().__init__()
        self.media_type = media_type
        self.pool = QThreadPool.globalInstance()
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout()

        # Input
        file_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setPlaceholderText(f"Select {self.media_type} file (or IP for Network)")
        btn_in = QPushButton("Browse")
        btn_in.clicked.connect(self.browse_file)
        file_row.addWidget(QLabel("Input:"))
        file_row.addWidget(self.file_input)
        file_row.addWidget(btn_in)
        layout.addLayout(file_row)

        # Message
        layout.addWidget(QLabel("Secret Message:"))
        self.msg_edit = QTextEdit()
        self.msg_edit.setPlaceholderText("Enter your secret message")
        layout.addWidget(self.msg_edit)

        # Password / Key
        layout.addWidget(QLabel("Password / Key:"))
        self.pass_edit = QLineEdit()
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addWidget(self.pass_edit)

        # Output
        out_row = QHBoxLayout()
        self.out_edit = QLineEdit()
        self.out_edit.setPlaceholderText("Optional output (file or destination IP)")
        btn_out = QPushButton("Browse")
        btn_out.clicked.connect(self.browse_output)
        out_row.addWidget(QLabel("Output:"))
        out_row.addWidget(self.out_edit)
        out_row.addWidget(btn_out)
        layout.addLayout(out_row)

        # Progress
        self.progress = QProgressBar()
        layout.addWidget(self.progress)

        # Buttons
        btn_row = QHBoxLayout()
        self.btn_encode = QPushButton("Encode")
        self.btn_decode = QPushButton("Decode")
        self.btn_copy = QPushButton("Copy Message")
        self.btn_encode.clicked.connect(self.on_encode)
        self.btn_decode.clicked.connect(self.on_decode)
        self.btn_copy.clicked.connect(lambda: QApplication.clipboard().setText(self.msg_edit.toPlainText()))
        btn_row.addWidget(self.btn_encode)
        btn_row.addWidget(self.btn_decode)
        btn_row.addWidget(self.btn_copy)
        layout.addLayout(btn_row)

        # Status
        self.status = QLabel("")
        self.status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.status)

        self.setLayout(layout)

    # ------------- UI helpers -------------
    def browse_file(self):
        if self.media_type in ("Image", "Audio", "Video", "Text"):
            path, _ = QFileDialog.getOpenFileName(self, f"Select {self.media_type} file")
            if path:
                self.file_input.setText(path)
        else:
            QMessageBox.information(self, "Info", "Network tab input is IP (no file browse).")

    def browse_output(self):
        if self.media_type in ("Image", "Audio", "Video", "Text"):
            path, _ = QFileDialog.getSaveFileName(self, f"Select output {self.media_type} file")
            if path:
                self.out_edit.setText(path)
        else:
            QMessageBox.information(self, "Info", "Network tab output is destination IP (no file browse).")

    def set_busy(self, busy: bool):
        self.btn_encode.setEnabled(not busy)
        self.btn_decode.setEnabled(not busy)
        self.progress.setRange(0, 0 if busy else 100)
        QApplication.processEvents()

    def reset_fields(self):
        """Clear fields after successful operation"""
        self.file_input.clear()
        self.msg_edit.clear()
        self.pass_edit.clear()
        self.out_edit.clear()
        self.progress.setValue(0)
        self.status.setText("")

    # ------------- Encode / Decode actions -------------
    def on_encode(self):
        f = self.file_input.text().strip()
        msg = self.msg_edit.toPlainText()
        pwd = self.pass_edit.text()
        out = self.out_edit.text().strip() or None

        if self.media_type != "Network" and not f:
            QMessageBox.warning(self, "Missing", "Please select input file.")
            return
        if not msg:
            QMessageBox.warning(self, "Missing", "Please enter a message.")
            return
        if not pwd:
            QMessageBox.warning(self, "Missing", "Password is required.")
            return

        self.status.setText("Encrypting message...")
        enc_msg = encrypt_message(msg, pwd)
        if not enc_msg:
            QMessageBox.critical(self, "Error", "Encryption failed.")
            return

        def job(signals: WorkerSignals):
            if self.media_type == "Image":
                ok = encode_image(f, enc_msg, pwd, out)
            elif self.media_type == "Audio":
                ok = encode_audio(f, enc_msg, pwd, out)
            elif self.media_type == "Video":
                ok = encode_video(f, enc_msg, pwd, out)
            elif self.media_type == "Text":
                ok = encode_text(open(f, 'r', encoding='utf-8').read(), enc_msg, pwd, out)
            else:
                src, dst = f, out
                if not (src and dst):
                    raise ValueError("Network encode requires source and destination IP.")
                ok = send_covert_message(src, dst, enc_msg, pwd)
            signals.progress.emit(100)
            return ok

        self.set_busy(True)
        w = Worker(job)
        w.signals.progress.connect(self.progress.setValue)
        w.signals.result.connect(self._on_encode_done)
        w.signals.error.connect(self._on_error)
        self.pool.start(w)

    def _on_encode_done(self, ok):
        self.set_busy(False)
        self.progress.setValue(100 if ok else 0)
        if ok:
            out = self.out_edit.text().strip() or "same as input"
            QMessageBox.information(self, "Success", f"✅ Encoding successful!\n\nOutput saved at:\n{out}")
            self.reset_fields()
        else:
            QMessageBox.critical(self, "Failed", "❌ Encoding failed")
            self.status.setText("❌ Encoding failed")

    def on_decode(self):
        f = self.file_input.text().strip()
        pwd = self.pass_edit.text()
        if self.media_type != "Network" and not f:
            QMessageBox.warning(self, "Missing", "Please select input file.")
            return
        if not pwd:
            QMessageBox.warning(self, "Missing", "Password is required.")
            return

        def job(signals: WorkerSignals):
            if self.media_type == "Image":
                hidden = decode_image(f, pwd)
            elif self.media_type == "Audio":
                hidden = decode_audio(f, pwd)
            elif self.media_type == "Video":
                hidden = decode_video(f, pwd)
            elif self.media_type == "Text":
                hidden = decode_text(f, pwd)
            else:
                iface, sender = pwd, f
                hidden = sniff_covert_message(iface, sender)

            final_msg = decrypt_message(hidden, pwd) if hidden else None
            signals.progress.emit(100)
            return {"ok": bool(final_msg), "msg": final_msg or hidden}

        self.set_busy(True)
        self.status.setText("Decoding...")
        w = Worker(job)
        w.signals.progress.connect(self.progress.setValue)
        w.signals.result.connect(self._on_decode_done)
        w.signals.error.connect(self._on_error)
        self.pool.start(w)

    def _on_decode_done(self, payload):
        self.set_busy(False)
        if payload.get("ok"):
            msg = payload.get("msg", "")
            self.msg_edit.setPlainText(msg)
            self.progress.setValue(100)
            QMessageBox.information(self, "Success", f"🔍 Decoding successful!\n\nHidden message:\n{msg}")
            self.reset_fields()
        else:
            QMessageBox.warning(self, "Not Found", "❌ No hidden message found.")
            self.status.setText("❌ No hidden message found.")

    def _on_error(self, err_text):
        self.set_busy(False)
        self.progress.setValue(0)
        QMessageBox.critical(self, "Error", err_text)
        self.status.setText("❌ Error occurred")


# ------------------ Main App ------------------
class SteganographyApp(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Universal Steganography Tool")
        self.setWindowIcon(QIcon("icon.png"))
        self.resize(950, 720)
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout()
        self.tabs = QTabWidget()
        self.tabs.addTab(StegoTab("Image"), "🖼 Image")
        self.tabs.addTab(StegoTab("Audio"), "🎵 Audio")
        self.tabs.addTab(StegoTab("Video"), "🎬 Video")
        self.tabs.addTab(StegoTab("Text"),  "📝 Text")
        self.tabs.addTab(StegoTab("Network"), "🌐 Network")
        layout.addWidget(self.tabs)

        # Theme toggle
        self.theme = QCheckBox("Dark Theme")
        self.theme.stateChanged.connect(self.toggle_theme)
        layout.addWidget(self.theme)

        self.setLayout(layout)
        self.apply_light_theme()

    def toggle_theme(self, state):
        if state == Qt.CheckState.Checked.value:
            self.apply_dark_theme()
        else:
            self.apply_light_theme()

    def apply_dark_theme(self):
        self.setStyleSheet("""
            QWidget { background: #222; color: #eee; }
            QLineEdit, QTextEdit { background: #333; color: #eee; border: 1px solid #444; }
            QPushButton { background: #444; color: #fff; border-radius: 6px; padding: 6px 10px; }
            QPushButton:hover { background: #555; }
            QProgressBar { background: #333; border: 1px solid #444; }
            QProgressBar::chunk { background-color: #4CAF50; }
            QTabBar::tab { background: #333; padding: 8px 16px; margin: 2px; border-radius: 8px; }
            QTabBar::tab:selected { background: #4CAF50; color: #fff; }
        """)

    def apply_light_theme(self):
        self.setStyleSheet("""
            QWidget { background: #f7f7f7; color: #111; }
            QLineEdit, QTextEdit { background: #fff; color: #111; border: 1px solid #ddd; }
            QPushButton { background: #4CAF50; color: #fff; border-radius: 6px; padding: 6px 10px; }
            QPushButton:hover { background: #45a049; }
            QProgressBar { background: #eee; border: 1px solid #ddd; }
            QProgressBar::chunk { background-color: #4CAF50; }
            QTabBar::tab { background: #eaeaea; padding: 8px 16px; margin: 2px; border-radius: 8px; }
            QTabBar::tab:selected { background: #4CAF50; color: #fff; }
        """)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    w = SteganographyApp()
    w.show()
    sys.exit(app.exec())
