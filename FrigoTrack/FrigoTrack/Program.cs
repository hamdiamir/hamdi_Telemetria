using System;
using System.Threading.Tasks;

namespace FrigoTrack
{
    class Program
    {
        static async Task Main(string[] args)
        {
            Console.WriteLine("=== AVVIO SISTEMA FRIGOTRACK ==-\n");

            // Avvia il server HTTP in background su un thread separato
            Task attivitaServer = Task.Run(() => ServerHttp.AvviaServer());

            // Attende mezzo secondo per assicurarsi che il server sia in ascolto
            await Task.Delay(500);

            // Avvia la simulazione dei client IoT
            await Client.EseguiSimulazione();

            Console.WriteLine("\nSimulazione completata. Premi un tasto per chiudere.");
            Console.ReadKey();
        }
    }
}