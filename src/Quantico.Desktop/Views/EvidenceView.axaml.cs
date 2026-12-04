using Avalonia.Controls;
using Avalonia.Markup.Xaml;

namespace Quantico.Desktop;

public sealed partial class EvidenceView : UserControl
{
    public EvidenceView() => AvaloniaXamlLoader.Load(this);
}
