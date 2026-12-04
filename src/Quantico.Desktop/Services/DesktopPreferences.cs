using System.Text.Json;

namespace Quantico.Desktop;

internal sealed record DesktopPreferences(string Workspace, string? OpenSsl, string Theme, bool NativeOnly)
{
    internal const string DefaultTheme = "Dark";
    private static readonly string Root = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "QUANTICO");
    private static readonly string FilePath = Path.Combine(Root, "desktop-preferences.json");

    internal static DesktopPreferences Load(DesktopOptions options)
    {
        var settings = new DesktopPreferences(Root, null, DefaultTheme, true);
        if (!options.TemporaryPreferences)
        {
            try
            {
                if (File.Exists(FilePath))
                    settings = JsonSerializer.Deserialize<DesktopPreferences>(File.ReadAllText(FilePath)) ?? settings;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException) { }
        }
        return settings with
        {
            Workspace = options.Workspace ?? settings.Workspace,
            OpenSsl = options.OpenSsl ?? settings.OpenSsl,
            NativeOnly = options.NativeOnly || options.OpenSsl is null && settings.NativeOnly
        };
    }

    internal void Save()
    {
        Directory.CreateDirectory(Root);
        string temporary = FilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temporary, JsonSerializer.Serialize(this));
            File.Move(temporary, FilePath, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
