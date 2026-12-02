using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace DropPorter.Wpf;

// Shows the Explorer thumbnail of a file (images, videos), or its file icon when
// it has none. Extraction runs off the UI thread, as the Shell documentation requires.
public sealed class FileThumbnail : Image
{
    public static readonly DependencyProperty PathProperty = DependencyProperty.Register(
        nameof(Path), typeof(string), typeof(FileThumbnail), new PropertyMetadata(null, (d, _) => ((FileThumbnail)d).Load()));

    private CancellationTokenSource? pendingLoad;

    public FileThumbnail()
    {
        Loaded += (_, _) => Load();
        Unloaded += (_, _) => pendingLoad?.Cancel();
    }

    public string? Path
    {
        get => (string?)GetValue(PathProperty);
        set => SetValue(PathProperty, value);
    }

    private async void Load()
    {
        pendingLoad?.Cancel();
        Source = null;
        var path = Path;
        if (!IsLoaded || string.IsNullOrEmpty(path)) return;
        var scale = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var size = Math.Max(Width, Height) * (double.IsFinite(scale) ? scale : 1);
        var pixels = double.IsFinite(size) ? Math.Max((int)Math.Ceiling(size), 16) : 64;
        using var request = new CancellationTokenSource();
        pendingLoad = request;
        try
        {
            var image = await ShellThumbnails.LoadAsync(path, pixels, request.Token).WaitAsync(request.Token);
            if (!request.IsCancellationRequested) Source = image;
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested)
        {
            // The control no longer represents this file.
        }
        finally
        {
            if (pendingLoad == request) pendingLoad = null;
        }
    }
}

internal static class ShellThumbnails
{
    private const int CacheLimit = 256;
    private static readonly Dictionary<(string, int, DateTime), BitmapSource?> Cache = new();
    private static readonly Queue<(string, int, DateTime)> CacheOrder = new();
    private static readonly BlockingCollection<Action> Work = new();
    private static readonly BlockingCollection<Action> CacheLookups = new();

    static ShellThumbnails()
    {
        // Cached rows can appear even when both extraction workers are busy with large files.
        foreach (var queue in new[] { CacheLookups, Work, Work })
        {
            var worker = new Thread(() => { foreach (var item in queue.GetConsumingEnumerable()) item(); })
            {
                IsBackground = true,
                Name = "DropPorter thumbnails",
            };
            worker.SetApartmentState(ApartmentState.STA);
            worker.Start();
        }
    }

    internal static Task<BitmapSource?> LoadAsync(string path, int pixels, CancellationToken cancellation)
    {
        var completion = new TaskCompletionSource<BitmapSource?>(TaskCreationOptions.RunContinuationsAsynchronously);
        CacheLookups.Add(() =>
        {
            try
            {
                if (cancellation.IsCancellationRequested) { completion.SetCanceled(cancellation); return; }
                var key = (path, pixels, File.GetLastWriteTimeUtc(path));
                lock (Cache)
                {
                    if (Cache.TryGetValue(key, out var cached)) { completion.SetResult(cached); return; }
                }
                const int thumbnailOnly = 0x8, inCacheOnly = 0x10;
                var thumbnail = Extract(path, pixels, thumbnailOnly | inCacheOnly);
                if (thumbnail is not null)
                {
                    Remember(key, thumbnail);
                    completion.SetResult(thumbnail);
                }
                else Work.Add(() => completion.SetResult(LoadOnWorker(path, pixels, cancellation)));
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or
                NotSupportedException or COMException or OutOfMemoryException)
            {
                Work.Add(() => completion.SetResult(LoadOnWorker(path, pixels, cancellation)));
            }
        });
        return completion.Task;
    }

    private static BitmapSource? LoadOnWorker(string path, int pixels, CancellationToken cancellation)
    {
        if (cancellation.IsCancellationRequested) return null;
        try
        {
            var key = (path, pixels, File.GetLastWriteTimeUtc(path));
            lock (Cache)
            {
                if (Cache.TryGetValue(key, out var cached)) return cached;
            }
            if (cancellation.IsCancellationRequested) return null;
            var image = ReadImageThumbnail(path, pixels) ?? Extract(path, pixels);
            Remember(key, image);
            return image;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or
            NotSupportedException or COMException or OutOfMemoryException)
        {
            return null;
        }
    }

    private static void Remember((string, int, DateTime) key, BitmapSource? image)
    {
        lock (Cache)
        {
            if (!Cache.TryAdd(key, image)) return;
            CacheOrder.Enqueue(key);
            if (Cache.Count > CacheLimit) Cache.Remove(CacheOrder.Dequeue());
        }
    }

    private static BitmapSource? ReadImageThumbnail(string path, int pixels)
    {
        var extension = System.IO.Path.GetExtension(path).ToLowerInvariant();
        if (extension is not (".jpg" or ".jpeg" or ".png" or ".bmp" or ".gif" or ".tif" or ".tiff")) return null;
        try
        {
            if (path.StartsWith(@"\\", StringComparison.Ordinal) ||
                (File.GetAttributes(path) & (FileAttributes.Offline | FileAttributes.ReparsePoint)) != 0) return null;
            using var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var decoder = BitmapDecoder.Create(file, BitmapCreateOptions.DelayCreation, BitmapCacheOption.None);
            var frame = decoder.Frames[0];
            BitmapSource image;
            if (frame.Thumbnail is { } embedded)
            {
                var scale = Math.Min(1, (double)pixels / Math.Max(embedded.PixelWidth, embedded.PixelHeight));
                var scaled = new TransformedBitmap(embedded, new ScaleTransform(scale, scale));
                image = new WriteableBitmap(scaled);
            }
            else
            {
                // Some codecs downsample only after allocating the original bitmap.
                if (decoder is not JpegBitmapDecoder && (long)frame.PixelWidth * frame.PixelHeight > 32000000)
                    return null;
                file.Position = 0;
                var reduced = new BitmapImage();
                reduced.BeginInit();
                reduced.StreamSource = file;
                reduced.CacheOption = BitmapCacheOption.OnLoad;
                if (frame.PixelWidth >= frame.PixelHeight) reduced.DecodePixelWidth = Math.Min(frame.PixelWidth, pixels);
                else reduced.DecodePixelHeight = Math.Min(frame.PixelHeight, pixels);
                reduced.EndInit();
                image = reduced;
            }
            var orientation = decoder switch
            {
                JpegBitmapDecoder => "/app1/ifd/{ushort=274}",
                TiffBitmapDecoder => "/ifd/{ushort=274}",
                _ => null
            };
            return OfferPreviewDecoder.OrientAndFreeze(image, frame, orientation);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or
            NotSupportedException or InvalidOperationException or FormatException or COMException)
        {
            return null;
        }
    }

    private static BitmapSource? Extract(string path, int pixels, int flags = 0)
    {
        var iid = typeof(IShellItemImageFactory).GUID;
        if (SHCreateItemFromParsingName(path, 0, ref iid, out var factory) != 0 || factory is null) return null;
        try
        {
            // RESIZETOFIT (0): the thumbnail, or the item's icon when there is none.
            if (factory.GetImage(new NativeSize(pixels, pixels), flags, out var bitmap) != 0 || bitmap == 0) return null;
            try { return ToBitmapSource(bitmap); }
            finally { DeleteObject(bitmap); }
        }
        finally { Marshal.ReleaseComObject(factory); }
    }

    private static BitmapSource? ToBitmapSource(nint bitmap)
    {
        if (GetObject(bitmap, Marshal.SizeOf<NativeBitmap>(), out var info) == 0 || info.Width <= 0 || info.Height <= 0) return null;
        var width = info.Width;
        var height = Math.Abs(info.Height);
        var pixels = new byte[width * height * 4];
        var header = new BitmapInfoHeader
        {
            Size = Marshal.SizeOf<BitmapInfoHeader>(), Width = width, Height = -height, // top-down rows
            Planes = 1, BitCount = 32,
        };
        var dc = CreateCompatibleDC(0);
        try
        {
            if (GetDIBits(dc, bitmap, 0, (uint)height, pixels, ref header, 0) == 0) return null;
        }
        finally { DeleteDC(dc); }
        // Thumbnails of opaque files can come without alpha; show them opaque.
        var hasAlpha = false;
        for (var i = 3; i < pixels.Length; i += 4) if (pixels[i] != 0) { hasAlpha = true; break; }
        var image = BitmapSource.Create(width, height, 96, 96, hasAlpha ? PixelFormats.Pbgra32 : PixelFormats.Bgr32,
            null, pixels, width * 4);
        image.Freeze();
        return image;
    }

    [ComImport, Guid("bcc18b79-ba16-442f-80c4-8a59c30c463b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItemImageFactory
    {
        [PreserveSig] int GetImage(NativeSize size, int flags, out nint bitmap);
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct NativeSize(int Width, int Height);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeBitmap { public int Type, Width, Height, WidthBytes; public ushort Planes, BitsPixel; public nint Bits; }

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapInfoHeader
    {
        public int Size, Width, Height; public short Planes, BitCount; public int Compression, SizeImage, XPelsPerMeter, YPelsPerMeter, ClrUsed, ClrImportant;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    private static extern int SHCreateItemFromParsingName(string path, nint bindContext, ref Guid iid,
        [MarshalAs(UnmanagedType.Interface)] out IShellItemImageFactory? item);
    [DllImport("gdi32.dll")] private static extern int GetObject(nint handle, int size, out NativeBitmap bitmap);
    [DllImport("gdi32.dll")] private static extern int GetDIBits(nint dc, nint bitmap, uint start, uint lines, byte[] bits, ref BitmapInfoHeader info, uint usage);
    [DllImport("gdi32.dll")] private static extern nint CreateCompatibleDC(nint dc);
    [DllImport("gdi32.dll")] private static extern bool DeleteDC(nint dc);
    [DllImport("gdi32.dll")] private static extern bool DeleteObject(nint handle);
}
