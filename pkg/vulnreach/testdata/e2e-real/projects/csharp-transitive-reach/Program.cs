using Benchmark.JsonBridge;
namespace MyApp {
  public class Program {
    public static object Decode(string raw) {
      return Reader.Parse(raw);
    }
  }
}
