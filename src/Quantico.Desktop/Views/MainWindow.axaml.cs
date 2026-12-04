
using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml;
using Avalonia.Platform.Storage;
using Avalonia.Styling;
using Avalonia.Threading;
using Quantico;

namespace Quantico.Desktop;

public sealed partial class MainWindow : Window
{
    private readonly DesktopViewModel model;
    private readonly Control[] pages;
    private bool pendingClose;

    public MainWindow() : this(App.CreateAssessment(), Program.Options) { }

    private MainWindow(AssessmentApplication application, DesktopOptions options)
    {
        AvaloniaXamlLoader.Load(this);
        pages = new[] { "Overview", "Assessment", "Environment", "Algorithms", "Tls", "Findings", "History", "Reports", "Settings" }
            .Select(name => this.FindControl<Control>(name + "Page")!).ToArray();
        model = new(application, options, ConfirmAsync);
        DataContext = model;
        model.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(DesktopViewModel.Theme) && Application.Current is { } app)
                app.RequestedThemeVariant = model.Theme switch
                {
                    "Dark" => ThemeVariant.Dark, "Light" => ThemeVariant.Light, _ => ThemeVariant.Default
                };
            if (pendingClose && model.Idle)
                Dispatcher.UIThread.Post(Close);
        };
        Closing += (_, args) =>
        {
            if (model.Idle)
                return;
            args.Cancel = true;
            pendingClose = true;
            model.Cancel();
        };
        Closed += (_, _) => model.StopClock();
        Opened += async (_, _) => await model.InitializeAsync();
    }

    private void Navigate(object? sender, SelectionChangedEventArgs args)
    {
        if (pages is null || sender is not ListBox list || !ReferenceEquals(args.Source, list))
            return;
        for (int i = 0; i < pages.Length; i++)
            pages[i].IsVisible = i == list.SelectedIndex;
        if (this.FindControl<ScrollViewer>("PageScroll") is { } viewer)
            viewer.Offset = default;
    }

    private async Task<bool> ConfirmAsync(string title, string message)
    {
        var dialog = new Window
        {
            Title = title, Width = 460, SizeToContent = SizeToContent.Height, CanResize = false,
            WindowStartupLocation = WindowStartupLocation.CenterOwner
        };
        var allow = new Button { Content = "Allow" };
        allow.Classes.Add("primary");
        Avalonia.Automation.AutomationProperties.SetAutomationId(allow, "ConsentAllow");
        var decline = new Button { Content = "Decline", IsCancel = true };
        Avalonia.Automation.AutomationProperties.SetAutomationId(decline, "ConsentDecline");
        allow.Click += (_, _) => dialog.Close(true);
        decline.Click += (_, _) => dialog.Close(false);
        dialog.Opened += (_, _) => decline.Focus();
        dialog.Content = new StackPanel
        {
            Margin = new Thickness(22), Spacing = 18, Children =
            {
                new TextBlock { Text = message, TextWrapping = Avalonia.Media.TextWrapping.Wrap },
                new StackPanel
                {
                    Orientation = Avalonia.Layout.Orientation.Horizontal, Spacing = 10,
                    HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Right, Children = { decline, allow }
                }
            }
        };
        return await dialog.ShowDialog<bool>(this);
    }

    private void Go(int page) => this.FindControl<ListBox>("Navigation")!.SelectedIndex = page;
    private async void Quick(object? sender, RoutedEventArgs args) { if (model.CanAssess) { Go(1); await model.AssessAsync(AssessmentMode.Quick); } }
    private async void Full(object? sender, RoutedEventArgs args) { if (model.CanAssess) { Go(1); await model.AssessAsync(AssessmentMode.Full); } }
    private async void Machine(object? sender, RoutedEventArgs args) => await model.AssessAsync(AssessmentMode.Full, machine: true);
    private void Cancel(object? sender, RoutedEventArgs args) => model.Cancel();
    private async void Setup(object? sender, RoutedEventArgs args) => await model.SetupAsync();
    private async void Refresh(object? sender, RoutedEventArgs args) => await model.RefreshAsync();
    private async void ApplySettings(object? sender, RoutedEventArgs args) => await model.SaveSettingsAsync();
    private async void Recover(object? sender, RoutedEventArgs args) => await model.RecoverAsync();
    private async void Compare(object? sender, RoutedEventArgs args) => await model.CompareAsync();
    private void OpenAssessment(object? sender, RoutedEventArgs args)
    {
        if (model.Selected is { } row) { model.Show(row); Go(7); }
    }

    private async void OpenLocal(object? sender, RoutedEventArgs args) => await model.OpenAsync(model.Displayed?.Entry.LocalHtmlPath);
    private async void OpenPublic(object? sender, RoutedEventArgs args) => await model.OpenAsync(model.Displayed?.Entry.SanitizedHtmlPath);
    private async void OpenJson(object? sender, RoutedEventArgs args) => await model.OpenAsync(model.Displayed?.Entry.EvidencePath);
    private async void OpenCsv(object? sender, RoutedEventArgs args) => await model.OpenAsync(model.Displayed?.Entry.TlsMatrixPath);
    private async void OpenFolder(object? sender, RoutedEventArgs args) => await model.OpenAsync(model.Displayed?.Entry.Directory);
    private async void Documentation(object? sender, RoutedEventArgs args) => await model.OpenAsync("https://github.com/iteracao/quantico/blob/main/README.md");
    private void ShowAbout(object? sender, RoutedEventArgs args) => this.FindControl<Border>("AboutCard")?.BringIntoView();
    private async void Repository(object? sender, RoutedEventArgs args) => await model.OpenAsync(ProductIdentity.Repository);

    private async void Export(object? sender, RoutedEventArgs args)
    {
        if (model.Displayed is null || !model.Idle)
            return;
        var file = await StorageProvider.SaveFilePickerAsync(new()
        {
            Title = "Save a sanitized report", SuggestedFileName = "quantico-public-report", DefaultExtension = "json",
            FileTypeChoices = new[] { ("JSON", "json"), ("HTML", "html"), ("CSV", "csv"), ("Markdown", "md"), ("Text", "txt") }
                .Select(pair => new FilePickerFileType(pair.Item1) { Patterns = [$"*.{pair.Item2}"] }).ToArray(),
            ShowOverwritePrompt = false
        });
        if (file?.TryGetLocalPath() is { } path)
            await model.ExportAsync(path);
    }

    private async void BrowseWorkspace(object? sender, RoutedEventArgs args)
    {
        var results = await StorageProvider.OpenFolderPickerAsync(new() { Title = "Select a local workspace" });
        if (results.FirstOrDefault()?.TryGetLocalPath() is { } path)
            model.Workspace = path;
    }

    private async void BrowseOpenSsl(object? sender, RoutedEventArgs args)
    {
        var results = await StorageProvider.OpenFilePickerAsync(new()
        {
            Title = "Select a trusted OpenSSL executable",
            FileTypeFilter = [new FilePickerFileType("Windows executable") { Patterns = ["*.exe"] }]
        });
        if (results.FirstOrDefault()?.TryGetLocalPath() is { } path)
            model.OpenSsl = path;
    }
}
