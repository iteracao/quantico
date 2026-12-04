using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

internal sealed record ProcessOutput(int ExitCode, string Output, string Error)
{
    internal const int Unavailable = -1;
}

internal static class LocalProcess
{
    internal static async Task<ProcessOutput> Run(string executable, string[] arguments, CancellationToken cancellation,
        int timeoutSeconds = 12)
    {
        using var buffer = new MemoryStream();
        var result = await Capture(executable, arguments, buffer, cancellation, timeoutSeconds);
        return result with { Output = Encoding.UTF8.GetString(buffer.GetBuffer(), 0, checked((int)buffer.Length)) };
    }

    internal static Task<ProcessOutput> RunSensitive(string executable, string[] arguments, MemoryStream destination,
        CancellationToken cancellation) => Capture(executable, arguments, destination, cancellation, 15, retainError: false);

    private static async Task<ProcessOutput> Capture(string executable, string[] arguments, MemoryStream destination,
        CancellationToken cancellation, int timeoutSeconds, bool retainError = true)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(executable)
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true
            }
        };
        foreach (var argument in arguments)
            process.StartInfo.ArgumentList.Add(argument);

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
        try
        {
            if (!process.Start())
                return new(ProcessOutput.Unavailable, "", "Process did not start.");
        }
        catch (Win32Exception error)
        {
            return new(ProcessOutput.Unavailable, "", $"Process start failed ({error.NativeErrorCode}).");
        }

        process.StandardInput.Close();
        using var errors = new MemoryStream();
        var outputTask = Drain(process.StandardOutput.BaseStream, destination, deadline.Token);
        var errorTask = Drain(process.StandardError.BaseStream, retainError ? errors : Stream.Null, deadline.Token);
        try
        {
            await Task.WhenAll(process.WaitForExitAsync(), outputTask, errorTask).WaitAsync(deadline.Token);
            return new(process.ExitCode, "", Encoding.UTF8.GetString(errors.GetBuffer(), 0, checked((int)errors.Length)));
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested)
        {
            return new(ProcessOutput.Unavailable, "", "Process deadline elapsed.");
        }
        finally
        {
            if (!process.HasExited)
            {
                try { process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) when (process.HasExited) { }
                await process.WaitForExitAsync(CancellationToken.None);
            }
            if (deadline.IsCancellationRequested)
            {
                try { await Task.WhenAll(outputTask, errorTask); }
                catch (OperationCanceledException) { }
            }
        }
    }

    private static async Task Drain(Stream source, Stream destination, CancellationToken cancellation)
    {
        byte[] buffer = new byte[8192];
        const int limit = 1024 * 1024;
        int captured = 0;
        try
        {
            while (await source.ReadAsync(buffer, cancellation) is int read && read > 0)
            {
                int count = Math.Min(read, limit - captured);
                if (count > 0)
                    destination.Write(buffer, 0, count);
                captured += count;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
}
