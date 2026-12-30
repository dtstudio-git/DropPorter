using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Windows;
using OleDataObject = System.Runtime.InteropServices.ComTypes.IDataObject;

namespace DropPorter.Wpf;

internal sealed class VirtualFileDrop
{
    private const string FileGroupDescriptor = "FileGroupDescriptorW";
    private const string FileContents = "FileContents";
    private const int FileNameCapacity = 260;
    private const int HasAttributes = 0x4, HasSize = 0x40;
    // The staging step enforces the same limits as Tx10ubSendFiles.h before writing to disk.
    private const int MaxFiles = 100;
    private const long MaxBytes = 0x1ffffffffL;
    private static readonly char[] InvalidNameChars = Path.GetInvalidFileNameChars();
    private readonly List<(DirectoryInfo Directory, List<string> Paths)> batches = [];

    internal static bool IsSupported(System.Windows.IDataObject data) =>
        data is OleDataObject && data.GetDataPresent(FileGroupDescriptor, autoConvert: false);

    // The drag source owns the data object. Read its streams before the Drop callback returns.
    internal string[] Stage(System.Windows.IDataObject data, int selectedCount)
    {
        var source = (OleDataObject)data;
        var descriptors = ReadDescriptors(source, selectedCount);
        var directory = Directory.CreateTempSubdirectory("DropPorter-");
        var paths = new List<string>(descriptors.Length);
        batches.Add((directory, paths));
        var buffer = new byte[64 * 1024];
        long remaining = MaxBytes;
        for (int index = 0; index < descriptors.Length; index++)
        {
            var descriptor = descriptors[index];
            string path = Path.Combine(directory.FullName, descriptor.Name);
            using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            paths.Add(path);
            remaining -= CopyContents(source, index, output, descriptor.Size, remaining, buffer);
        }
        return paths.ToArray();
    }

    internal void RemoveUnused(IReadOnlyList<string> selectedPaths)
    {
        for (int index = batches.Count - 1; index >= 0; index--)
        {
            var (directory, paths) = batches[index];
            if (paths.Any(path => selectedPaths.Contains(path, StringComparer.OrdinalIgnoreCase))) continue;
            try
            {
                directory.Refresh();
                if (directory.Exists && (directory.Attributes & FileAttributes.ReparsePoint) == 0)
                {
                    foreach (string path in paths) File.Delete(path);
                    if (!directory.EnumerateFileSystemInfos().Any()) directory.Delete();
                }
                batches.RemoveAt(index);
            }
            catch (DirectoryNotFoundException) { batches.RemoveAt(index); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                // A still-open file can be retried on the next refresh.
                Debug.WriteLine(error);
            }
        }
    }

    private static (string Name, long? Size)[] ReadDescriptors(OleDataObject source, int selectedCount)
    {
        var format = Format(FileGroupDescriptor, -1, TYMED.TYMED_HGLOBAL);
        source.GetData(ref format, out var medium);
        try
        {
            if (medium.tymed != TYMED.TYMED_HGLOBAL || GlobalSize(medium.unionmember) < sizeof(int))
                throw new InvalidDataException();
            nint memory = Lock(medium.unionmember);
            try
            {
                int count = Marshal.ReadInt32(memory);
                int descriptorSize = Marshal.SizeOf<FileDescriptor>();
                if (count <= 0 || count > MaxFiles - selectedCount ||
                    GlobalSize(medium.unionmember) < (nuint)(sizeof(int) + descriptorSize * count))
                    throw new InvalidDataException();

                var descriptors = new (string Name, long? Size)[count];
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                long remaining = MaxBytes;
                for (int index = 0; index < count; index++)
                {
                    var descriptor = Marshal.PtrToStructure<FileDescriptor>(memory + sizeof(int) + descriptorSize * index);
                    string name = descriptor.Name;
                    if ((descriptor.Flags & HasAttributes) != 0 &&
                        (descriptor.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device)) != 0)
                        throw new InvalidDataException();
                    if (string.IsNullOrWhiteSpace(name) || name.Length > 255 || name.EndsWith('.') || name.EndsWith(' ') ||
                        name.IndexOfAny(InvalidNameChars) >= 0 || IsDeviceName(name) || !names.Add(name))
                        throw new InvalidDataException();

                    long? size = null;
                    if ((descriptor.Flags & HasSize) != 0)
                    {
                        ulong declaredSize = ((ulong)descriptor.SizeHigh << 32) | descriptor.SizeLow;
                        if (declaredSize > (ulong)remaining) throw new InvalidDataException();
                        size = (long)declaredSize;
                        remaining -= size.Value;
                    }
                    descriptors[index] = (name, size);
                }
                return descriptors;
            }
            finally { GlobalUnlock(medium.unionmember); }
        }
        finally { ReleaseStgMedium(ref medium); }
    }

    private static bool IsDeviceName(string name)
    {
        int dot = name.IndexOf('.');
        string stem = (dot < 0 ? name : name[..dot]).TrimEnd().ToUpperInvariant();
        return stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" ||
            stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal)) &&
            "123456789¹²³".Contains(stem[3]);
    }

    private static long CopyContents(OleDataObject source, int index, FileStream output, long? size, long remaining, byte[] buffer)
    {
        var format = Format(FileContents, index, TYMED.TYMED_ISTREAM | TYMED.TYMED_HGLOBAL);
        source.GetData(ref format, out var medium);
        try
        {
            long limit = size ?? remaining;
            if (limit > remaining) throw new InvalidDataException();
            switch (medium.tymed)
            {
                case TYMED.TYMED_ISTREAM when medium.unionmember != 0:
                    CopyStream(medium.unionmember, output, limit, buffer);
                    break;
                case TYMED.TYMED_HGLOBAL:
                    CopyMemory(medium.unionmember, output, size, limit, buffer);
                    break;
                default:
                    throw new InvalidDataException();
            }
            if (size is long expected && output.Length != expected) throw new InvalidDataException();
            return output.Length;
        }
        finally { ReleaseStgMedium(ref medium); }
    }

    private static void CopyStream(nint pointer, FileStream output, long limit, byte[] buffer)
    {
        object storage = Marshal.GetUniqueObjectForIUnknown(pointer);
        nint read = Marshal.AllocHGlobal(sizeof(int));
        try
        {
            if (storage is not IStream stream) throw new InvalidDataException();
            while (true)
            {
                Marshal.WriteInt32(read, 0);
                stream.Read(buffer, buffer.Length, read);
                int count = Marshal.ReadInt32(read);
                if (count == 0) break;
                if ((uint)count > buffer.Length || count > limit - output.Position) throw new InvalidDataException();
                output.Write(buffer, 0, count);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(read);
            Marshal.ReleaseComObject(storage);
        }
    }

    private static void CopyMemory(nint handle, FileStream output, long? size, long limit, byte[] buffer)
    {
        ulong available = GlobalSize(handle);
        ulong length = size is long declared ? (ulong)declared : available;
        if (length > available || length > (ulong)limit) throw new InvalidDataException();
        if (length == 0) return;
        nint memory = Lock(handle);
        try
        {
            for (long offset = 0; (ulong)offset < length;)
            {
                int count = (int)Math.Min((ulong)buffer.Length, length - (ulong)offset);
                Marshal.Copy(memory + (nint)offset, buffer, 0, count);
                output.Write(buffer, 0, count);
                offset += count;
            }
        }
        finally { GlobalUnlock(handle); }
    }

    private static FORMATETC Format(string name, int index, TYMED medium) => new()
    {
        cfFormat = unchecked((short)DataFormats.GetDataFormat(name).Id),
        dwAspect = DVASPECT.DVASPECT_CONTENT,
        lindex = index,
        tymed = medium,
    };

    private static nint Lock(nint handle)
    {
        nint memory = GlobalLock(handle);
        if (memory == 0) throw new InvalidDataException();
        return memory;
    }

    // FILEDESCRIPTORW, preceded by a 32-bit item count in FILEGROUPDESCRIPTORW.
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FileDescriptor
    {
        public int Flags;
        public Guid Clsid;
        public int Width, Height, X, Y;
        public FileAttributes Attributes;
        public FILETIME CreationTime, AccessTime, WriteTime;
        public uint SizeHigh, SizeLow;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = FileNameCapacity)] public string Name;
    }

    [DllImport("ole32.dll")] private static extern void ReleaseStgMedium(ref STGMEDIUM medium);
    [DllImport("kernel32.dll")] private static extern nuint GlobalSize(nint handle);
    [DllImport("kernel32.dll")] private static extern nint GlobalLock(nint handle);
    [DllImport("kernel32.dll")] private static extern bool GlobalUnlock(nint handle);
}
