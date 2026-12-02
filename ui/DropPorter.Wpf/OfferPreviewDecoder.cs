using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using CoreJ2K;
using CoreJ2K.Configuration;

namespace DropPorter.Wpf;

internal static class OfferPreviewDecoder
{
    internal static BitmapSource? Decode(string path)
    {
        const int maxBytes = 1024 * 1024;
        const int maxEdge = 1024;
        try
        {
            // The worker keeps a delete-on-close handle open while approval is pending.
            byte[] encoded;
            using (var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                var length = file.Length;
                if (length is < 8 or > maxBytes) return null;
                encoded = new byte[(int)length];
                file.ReadExactly(encoded);
            }
            if (encoded.AsSpan() is [0, 0, 0, 12, 0x6a, 0x50, 0x20, 0x20, 0x0d, 0x0a, 0x87, 0x0a, ..]
                or [0xff, 0x4f, 0xff, 0x51, ..])
                return DecodeJpeg2000Preview(encoded, maxEdge);

            using var stream = new MemoryStream(encoded, writable: false);
            var header = encoded.AsSpan(0, 8);
            const BitmapCreateOptions options = BitmapCreateOptions.IgnoreColorProfile;
            const BitmapCacheOption cache = BitmapCacheOption.None;
            BitmapDecoder? decoder = header switch
            {
                [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] => new PngBitmapDecoder(stream, options, cache),
                [0xff, 0xd8, 0xff, ..] => new JpegBitmapDecoder(stream, options, cache),
                [0x49, 0x49, 0x2a, 0x00, ..] or [0x4d, 0x4d, 0x00, 0x2a, ..] => new TiffBitmapDecoder(stream, options, cache),
                _ => null
            };
            if (decoder is null || decoder.Frames.Count == 0) return null;
            var frame = decoder.Frames[0];
            var width = frame.PixelWidth;
            var height = frame.PixelHeight;
            if (width is < 1 or > maxEdge || height is < 1 or > maxEdge) return null;

            var converted = new FormatConvertedBitmap(frame, PixelFormats.Pbgra32, null, 0);
            var stride = width * 4;
            var pixels = new byte[stride * height];
            converted.CopyPixels(pixels, stride, 0);
            var preview = BitmapSource.Create(width, height, 96, 96, PixelFormats.Pbgra32, null, pixels, stride);
            var query = decoder switch
            {
                JpegBitmapDecoder => "/app1/ifd/{ushort=274}",
                TiffBitmapDecoder => "/ifd/{ushort=274}",
                _ => null
            };
            return OrientAndFreeze(preview, frame, query);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or
            NotSupportedException or InvalidOperationException or FormatException or COMException or OverflowException or OperationCanceledException)
        {
            return null;
        }
    }

    internal static BitmapSource OrientAndFreeze(BitmapSource preview, BitmapFrame frame, string? query)
    {
        Matrix transform = (query is null ? 1 : ReadOfferOrientation(frame, query)) switch
        {
            2 => new(-1, 0, 0, 1, 0, 0),
            3 => new(-1, 0, 0, -1, 0, 0),
            4 => new(1, 0, 0, -1, 0, 0),
            5 => new(0, 1, 1, 0, 0, 0),
            6 => new(0, 1, -1, 0, 0, 0),
            7 => new(0, -1, -1, 0, 0, 0),
            8 => new(0, -1, 1, 0, 0, 0),
            _ => Matrix.Identity
        };
        if (!transform.IsIdentity) preview = new TransformedBitmap(preview, new MatrixTransform(transform));
        preview.Freeze();
        return preview;
    }

    private static BitmapSource? DecodeJpeg2000Preview(byte[] encoded, int maxEdge)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var configuration = new J2KDecoderConfiguration()
            .WithLimits(DecoderLimits.Strict.WithMaxPixels(maxEdge * maxEdge)
                .WithMaxMemoryBytes(40L * 1024 * 1024).WithMaxTileComponents(256))
            .WithMaxDegreeOfParallelism(1)
            .WithCancellationToken(timeout.Token)
            .WithVerbose(false);
        using var image = J2kImage.FromBytes(encoded, configuration);
        var width = image.Width;
        var height = image.Height;
        var components = image.NumberOfComponents;
        if (width is < 1 || width > maxEdge || height is < 1 || height > maxEdge ||
            components is not (1 or 3 or 4))
            return null;

        var format = components switch { 1 => PixelFormats.Gray8, 3 => PixelFormats.Rgb24, _ => PixelFormats.Bgra32 };
        var stride = width * components;
        var pixels = new byte[stride * height];
        if (components == 1)
            image.ToComponentBytes(0, pixels);
        else
        {
            var plane = new byte[width * height];
            for (var component = 0; component < components; component++)
            {
                image.ToComponentBytes(component, plane);
                var channel = components == 4 && component < 3 ? 2 - component : component;
                for (var pixel = 0; pixel < plane.Length; pixel++)
                    pixels[pixel * components + channel] = plane[pixel];
            }
        }
        var bitmap = BitmapSource.Create(width, height, 96, 96, format, null, pixels, stride);
        bitmap.Freeze();
        return bitmap;
    }

    private static ushort ReadOfferOrientation(BitmapFrame frame, string query)
    {
        try
        {
            return frame.Metadata is BitmapMetadata metadata && metadata.GetQuery(query) is ushort orientation
                ? orientation : (ushort)1;
        }
        catch (Exception error) when (error is IOException or ArgumentException or InvalidOperationException or
            NotSupportedException or FormatException or COMException)
        {
            return 1;
        }
    }
}
