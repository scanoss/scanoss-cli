using FluentAssertions.Json;
namespace MyApp {
 public class Program {
  public static void Check(JTokenAssertions token, string text) {
   token.BeEquivalentTo(text, "");
  }
 }
}
