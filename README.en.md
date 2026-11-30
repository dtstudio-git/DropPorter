# Drop Porter

[日本語](README.md) | **English**

Send and receive photos, videos, documents, and other files between a Windows PC and an iPhone or another AirDrop-compatible device.

Drop Porter supports two USB Wi-Fi adapters: the Archer TX10UB Nano and the Archer TX20U Nano V1. Bluetooth is also required.

## Supported Wi-Fi adapters and drivers

| Wi-Fi adapter | Supported TP-Link driver versions |
| --- | --- |
| [TP-Link Archer TX10UB Nano](https://www.tp-link.com/jp/support/download/archer-tx10ub-nano/) | 5001.19.113.1 ([Japan](https://www.tp-link.com/jp/support/download/archer-tx10ub-nano/))<br>5001.19.113.1 ([US release dated June 21, 2024](https://www.tp-link.com/us/support/download/archer-tx10ub-nano/v1.60/)) |
| [TP-Link Archer TX20U Nano V1](https://www.tp-link.com/jp/support/download/archer-tx20u-nano/) | 5001.19.128.4, 5001.19.128.1, or 5001.19.113.2 |

## Download for Windows

[Download Drop Porter 0.2.0 for Windows x64 (ZIP)](https://github.com/dtstudio-git/DropPorter/releases/download/v0.2.0/DropPorter-0.2.0-Windows-x64.zip)

Extract the ZIP, plug the Wi-Fi adapter into your PC, and run `DropPorter.exe`. [Setup and driver instructions (Japanese)](docs/DropPorter_Readme.txt)

## Wi-Fi during transfers

When you start sending or receiving files, Windows asks for administrator permission. The adapter temporarily disconnects from Wi-Fi during the transfer. Drop Porter restores its previous connection state when the transfer finishes.

For back-to-back transfers, open Settings and enable **送受信のたびにWi-Fiを元に戻さない** (“Skip Wi-Fi restoration after each transfer”) to reduce the wait between transfers. Drop Porter restores the adapter to its previous state when you close the app or turn the setting off.

## Build from source

Install Visual Studio 2026 with the **Desktop development with C++** workload, MSVC v145, Windows SDK 10.0.28000.0, and the .NET 10 SDK. Open a Visual Studio Developer Command Prompt and run the following command from the repository root.

```cmd
MSBuild.exe tools/DropPorterWpf.proj
```

## License

Drop Porter is distributed under the [MIT License](LICENSE). Bundled libraries have their own licenses.

- lwIP 2.2.1 — [BSD 3-Clause License](third_party/lwip/COPYING)
- zlib 1.4 — [zlib License](third_party/zlib/LICENSE)

The WPF project uses NuGet to restore the Windows App SDK and CoreJ2K. [WPF project file](ui/DropPorter.Wpf/DropPorter.Wpf.csproj)

The [OWL](https://github.com/seemoo-lab/owl) and [OpenDrop](https://github.com/seemoo-lab/opendrop) projects served as references for AirDrop interoperability.
