<h1 align="center">
  🔐 匿名化ツール
</h1>

<p align="center">
  <strong>Toshi's Midnight Laboratory</strong><br>
  <em>深夜の研究室から生まれたデスクトップアプリ</em>
</p>

<p align="center">
  <a href="https://toshi-lab.sakura.ne.jp/app-detail.html">🌐 公式サイト</a>&nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="https://toshi-lab.sakura.ne.jp/app-detail.html">⬇ ダウンロード</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-v1.1.0-blue" alt="Version">
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11-0078d4" alt="Platform">
  <img src="https://img.shields.io/badge/python-3.10+-3776AB" alt="Python">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="License">
</p>

---

医療・研究データのID匿名化を一括で行うデスクトップアプリケーション。

フォルダをドラッグ&ドロップするだけで、フォルダ名・ファイル名・テキストファイル内容・DICOMタグに含まれるIDを一括匿名化。入力データの構造を自動判別し、ID名サブフォルダ・直接DICOM・CSV/Excelのみのいずれにも対応します。

## Features

- **3つの匿名化モード** — Feistel暗号化（可逆） / 対応表作成 / DICOMタグのみ
- **データ構造の自動判別** — サブフォルダ / 直接DICOM / CSV・Excelのみ の3パターンに対応
- **ID列の自動検出** — ヘッダ名ではなく列の値で判定、桁数の異なるID列を正しく区別
- **名前列の自動検出** — ヘッダキーワードから患者名・氏名列を検出して空白化
- **15種類のDICOMタグ書き換え** — 個別にON/OFF可能
- **Office文書対応** — Excel / Word / PowerPoint 内のID置換
- **暗号学的安全性** — Feistel cipher + PBKDF2-SHA256（131ビットエントロピー）

## Quick Start

### ビルド済み exe を使う

[公式サイト](https://toshi-lab.sakura.ne.jp/app-detail.html)からダウンロードしてすぐ使えます。インストール不要。

### ソースから実行する

```bash
pip install customtkinter pydicom openpyxl windnd
python full_anonymizer.py
```

### exe をビルドする

```bash
pip install pyinstaller
pyinstaller 匿名化ツール.spec
```

## Documentation

使い方・匿名化モードの詳細・対応データ構造・ID検出ロジック・暗号強度・FAQ は公式サイトに掲載しています：

**[📖 匿名化ツール ドキュメント](https://toshi-lab.sakura.ne.jp/app-detail.html)**

## Repository Structure

```
├── full_anonymizer.py          ソースコード（全機能1ファイル）
├── app_icon.ico                アプリアイコン
├── 匿名化ツール.spec            PyInstaller ビルド設定
├── THIRD_PARTY_LICENSES.txt    サードパーティライセンス
└── LICENSE                     MIT License
```

## License

[MIT License](LICENSE)

---

<p align="center">
  <strong><a href="https://toshi-lab.sakura.ne.jp/">Toshi's Midnight Laboratory</a></strong><br>
  <sub>誰もが寝静まった深夜に、ふと浮かんだアイデアをコードに変える。</sub>
</p>
