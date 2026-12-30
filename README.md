# Drop Porter

**日本語** | [English](README.en.md)

Windows PCとiPhoneなどのAirDrop対応機器の間で、写真や動画、書類などのファイルを送受信できます。

現在対応しているWi-Fi子機はArcher TX10UB NanoとArcher TX20U Nano V1の2機種です。Bluetoothも必要です。

## 対応するWi-Fi子機とドライバー

| Wi-Fi子機 | 純正ドライバーのバージョン |
| --- | --- |
| [TP-Link Archer TX10UB Nano](https://www.tp-link.com/jp/support/download/archer-tx10ub-nano/) | 5001.19.113.1（[日本向け](https://www.tp-link.com/jp/support/download/archer-tx10ub-nano/)）<br>5001.19.113.1（[米国向け 20240621バージョン](https://www.tp-link.com/us/support/download/archer-tx10ub-nano/v1.60/)） |
| [TP-Link Archer TX20U Nano V1](https://www.tp-link.com/jp/support/download/archer-tx20u-nano/) | 5001.19.128.4、5001.19.128.1、5001.19.113.2 |

## ダウンロード

[DropPorter-0.3.1-Windows-x64.zip（Windows x64）](https://github.com/dtstudio-git/DropPorter/releases/download/v0.3.1/DropPorter-0.3.1-Windows-x64.zip) をダウンロードできます。

ZIPを展開し、子機をPCに接続してから `DropPorter.exe` を起動してください。詳しい起動手順とドライバーの案内は [DropPorter_Readme.txt](docs/DropPorter_Readme.txt) を参照してください。

## 使用時の注意

送受信を始めると、Windowsが管理者権限の許可を求めます。使用する子機のWi-Fi接続は送受信中に一時的に切れ、送受信が終わると元の接続に戻ります。

続けて送受信するときは、設定で「アプリを閉じるまでAirDrop用の状態を維持する」をオンにすると待ち時間を短くできます。アプリを閉じるか設定をオフにすると元の接続に戻ります。

## ビルド

ビルドにはVisual Studio 2026の「C++によるデスクトップ開発」、MSVC v145、Windows SDK 10.0.28000.0、.NET 10 SDKが必要です。Visual Studioの開発者コマンドプロンプトを開き、リポジトリのルートで次を実行します。

```cmd
MSBuild.exe tools/DropPorterWpf.proj
```

## ライセンス

Drop Porter本体は [MITライセンス](LICENSE) で公開しています。同梱するライブラリには、それぞれのライセンスが適用されます。

- lwIP 2.2.1（[BSD 3-Clauseライセンス](third_party/lwip/COPYING)）
- zlib 1.4（[zlibライセンス](third_party/zlib/LICENSE)）

Windows App SDKとCoreJ2Kは、[WPFプロジェクト](ui/DropPorter.Wpf/DropPorter.Wpf.csproj) のビルド時にNuGetで復元されます。

AirDropとの相互運用にあたり、[OWL](https://github.com/seemoo-lab/owl) と [OpenDrop](https://github.com/seemoo-lab/opendrop) を参考にしました。
