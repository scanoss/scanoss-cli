using Newtonsoft.Json;
namespace MyApp {
  public class Program {
    public static string Encode(object x) {
      return JsonConvert.SerializeObject(x);
    }
  }
}
