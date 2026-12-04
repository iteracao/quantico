namespace Quantico;

/// <summary>Dispatches the bounded worker protocol from a dedicated child-process entry point.</summary>
public static class OpenSslWorkerEntry
{
    /// <remarks>Only call this entry point in a worker process. Parent-pipe closure terminates that process.</remarks>
    public static Task<int> RunAsync(string executable, string version, string algorithm, Stream? parentPipe, TextWriter output) =>
        OpenSslWorker.Run(executable, version, algorithm, parentPipe, output);
}
