namespace Aegis.Application.Abstractions.Authentication;

public interface IApplicationTerminationService
{
    void Terminate(int exitCode);
}
