# 匿名化ツール (Anonymizer Tool)

医療・研究データのID匿名化を一括で行うWindows向けデスクトップアプリケーション

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-blue" alt="Python">
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0078d4" alt="Windows">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="License">
</p>

## 概要

フォルダをドラッグ&ドロップするだけで、フォルダ名・ファイル名・テキストファイル内容・DICOMタグに含まれるIDを一括匿名化。Feistel暗号化による可逆変換、対応表CSVの自動生成、DICOMタグ限定モードなど、研究データの取り扱いに必要な機能を揃えています。

入力データの構造を自動判別し、ID名サブフォルダがある場合・親フォルダに直接DICOMがある場合・CSV/Excelのみの場合のいずれにも対応します。CSV/Excel内のID列は値のパターンから自動検出し、名前列はヘッダキーワードから自動検出して匿名化します。

## 主な機能

- **3つの匿名化モード** — Feistel暗号化（可逆） / 対応表作成 / DICOMタグのみ
- **データ構造の自動判別** — サブフォルダ / 直接DICOM / CSV・Excelのみ の3パターンに対応
- **ID列の自動検出** — ヘッダ名ではなく列の値で判定し、桁数の異なるID列を正しく区別
- **名前列の自動検出** — ヘッダキーワードから患者名・氏名列を検出して空白化
- **15種類のDICOMタグ** — 個別にON/OFF可能
- **Office文書対応** — Excel / Word / PowerPoint 内のID置換
- **ドラッグ&ドロップ** — フォルダをドロップするだけで実行

## ダウンロード（ビルド済みexe）

ビルド済みの実行ファイルは以下のサイトからダウンロードできます：

**[Toshi's Midnight Laboratory - 匿名化ツール](https://toshi-lab.sakura.ne.jp/app-detail.html)**

## ソースからの実行

### 必要環境

- Python 3.10 以上
- Windows 10 / 11

### 依存ライブラリ

```bash
pip install customtkinter pydicom openpyxl windnd
```

### 実行

```bash
python full_anonymizer.py
```

### ビルド（exe化）

```bash
pip install pyinstaller
pyinstaller 匿名化ツール.spec
```

`dist/匿名化ツール.exe` が生成されます。

## ファイル構成

| ファイル | 説明 |
|---|---|
| `full_anonymizer.py` | メインソースコード（全機能を1ファイルに集約） |
| `app_icon.ico` | アプリケーションアイコン |
| `匿名化ツール.spec` | PyInstallerビルド設定 |
| `THIRD_PARTY_LICENSES.txt` | サードパーティライセンス |

## 詳細ドキュメント

機能の詳細説明（匿名化モード、データ構造パターン、ID列検出ロジック、暗号強度など）は、公式サイトを参照してください：

**[匿名化ツール 詳細ページ](https://toshi-lab.sakura.ne.jp/app-detail.html)**

## ライセンス

MIT License - 詳細は [LICENSE](LICENSE) を参照してください。
