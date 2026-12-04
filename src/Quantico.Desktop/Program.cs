using Avalonia;
using Quantico;

namespace Quantico.Desktop;

internal static class Program
{
    internal static ApplicationIdentity Identity { get; } = ApplicationIdentity.FromAssembly(typeof(Program).Assembly);
    internal static DesktopOptions Options { get; private set; } = new();

    [STAThread]
    public static int Main(string[] args)
    {
        if (args is ["--openssl-worker", var path, var version, var algorithm])
            return OpenSslWorkerEntry.RunAsync(path, version, algorithm,
                Console.IsInputRedirected ? Console.OpenStandardInput() : null, Console.Out).GetAwaiter().GetResult();
        if (args is ["--version"] or ["--version", "--full"])
        {
            Console.WriteLine(args.Length == 1 ? Identity.BuildLabel : Identity.FullBuildLabel);
            return 0;
        }
        if (!OperatingSystem.IsWindows() || !DesktopOptions.TryParse(args, out var options))
            return 2;
        Options = options;
        return AppBuilder.Configure<App>().UsePlatformDetect().StartWithClassicDesktopLifetime([]);
    }
}

internal sealed record DesktopOptions(string? Workspace = null, string? OpenSsl = null, bool NativeOnly = false,
    bool TemporaryPreferences = false)
{
    internal static bool TryParse(string[] args, out DesktopOptions options)
    {
        options = new();
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--workspace" when i + 1 < args.Length: options = options with { Workspace = args[++i] }; break;
                case "--openssl" when i + 1 < args.Length: options = options with { OpenSsl = args[++i] }; break;
                case "--native-only": options = options with { NativeOnly = true }; break;
                case "--temporary-preferences": options = options with { TemporaryPreferences = true }; break;
                default: return false;
            }
        }
        return true;
    }
}
