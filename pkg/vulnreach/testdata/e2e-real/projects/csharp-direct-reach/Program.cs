using Newtonsoft.Json;
namespace MyApp {
  public class Program {
    public static object Decode(string raw) {
      return JsonConvert.DeserializeObject(raw);
    }
  }
}
