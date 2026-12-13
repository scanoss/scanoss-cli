using Newtonsoft.Json.Linq;
namespace Benchmark.JsonBridge {
  public static class Reader {
    public static object Parse(string raw) {
      return JToken.Parse(raw);
    }

    public static string Name() {
      return "benchmark";
    }
  }
}
