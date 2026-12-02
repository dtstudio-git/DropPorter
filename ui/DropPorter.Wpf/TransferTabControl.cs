using System.Windows;
using System.Windows.Controls;

namespace DropPorter.Wpf;

public sealed class TransferTabControl : TabControl
{
    public static readonly DependencyProperty RecoveryContentProperty =
        DependencyProperty.Register(nameof(RecoveryContent), typeof(UIElement), typeof(TransferTabControl));

    public UIElement? RecoveryContent
    {
        get => (UIElement?)GetValue(RecoveryContentProperty);
        set => SetValue(RecoveryContentProperty, value);
    }

    // Shown at the right end of the tab header row.
    public static readonly DependencyProperty HeaderContentProperty =
        DependencyProperty.Register(nameof(HeaderContent), typeof(UIElement), typeof(TransferTabControl));

    public UIElement? HeaderContent
    {
        get => (UIElement?)GetValue(HeaderContentProperty);
        set => SetValue(HeaderContentProperty, value);
    }

    // Disables tab navigation and page controls while keeping the recovery/closing banner active.
    public static readonly DependencyProperty IsChromeEnabledProperty =
        DependencyProperty.Register(nameof(IsChromeEnabled), typeof(bool), typeof(TransferTabControl), new PropertyMetadata(true));

    public bool IsChromeEnabled
    {
        get => (bool)GetValue(IsChromeEnabledProperty);
        set => SetValue(IsChromeEnabledProperty, value);
    }
}
