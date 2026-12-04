namespace Quantico;

// Keep the empty file. Removing it after unlocking races another process opening it.
internal static class WorkspaceOperation
{
    internal static FileStream Open(string directory) =>
        new(Path.Combine(directory, ".quantico-operation.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

    internal static bool IsBusy(IOException error) => (error.HResult & 0xFFFF) is 32 or 33;
}
