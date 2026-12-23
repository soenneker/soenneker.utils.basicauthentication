using Soenneker.Tests.Unit;

namespace Soenneker.Utils.BasicAuthentication.Tests;

public sealed class BasicAuthenticationUtilTests : UnitTest
{
    [Test]
    public async System.Threading.Tasks.Task Encodes_key_only_and_long_utf8_credentials()
    {
        await Assert.That(BasicAuthenticationUtil.CreateBasicHeader("key")).IsEqualTo("Basic a2V5Og==");
        string password = new string('é', 300);
        string expected = System.Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("user:" + password));
        await Assert.That(BasicAuthenticationUtil.CreateBasicHeader("user", password)).IsEqualTo("Basic " + expected);
    }
}
