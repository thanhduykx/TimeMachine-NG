// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Windows;
using TimeMachineNG.App.ViewModels;

namespace TimeMachineNG.App;

public partial class App : Application
{
    private void Application_Startup(object sender, StartupEventArgs e)
    {
        bool smokeTest = e.Args.Any(a => string.Equals(a, "--smoke-test", StringComparison.OrdinalIgnoreCase));
        var window = new MainWindow();

        if (smokeTest)
        {
            if (window.DataContext is MainViewModel vm &&
                vm.DriversCount > 0 &&
                vm.ServicesCount > 0 &&
                vm.Snapshots.Count > 0)
            {
                window.Close();
                Shutdown(0);
                return;
            }
            window.Close();
            Shutdown(1);
            return;
        }

        window.Show();
    }
}
