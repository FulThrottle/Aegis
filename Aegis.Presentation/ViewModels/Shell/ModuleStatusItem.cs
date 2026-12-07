namespace Aegis.Presentation.ViewModels.Shell;

public sealed class ModuleStatusItem
{
    public ModuleStatusItem(string name, string state, string detail)
    {
        Name = name;
        State = state;
        Detail = detail;
    }

    public string Name { get; }

    public string State { get; }

    public string Detail { get; }
}
