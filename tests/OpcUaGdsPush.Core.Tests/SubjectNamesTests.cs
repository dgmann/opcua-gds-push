using OpcUaGdsPush.Internal;
using Xunit;

namespace OpcUaGdsPush.Core.Tests;

public sealed class SubjectNamesTests
{
    [Theory]
    [InlineData("CN=Press 4, O=Example", "CN=Press 4/O=Example")]
    [InlineData("CN=Press 4,O=Example,C=DE", "CN=Press 4/O=Example/C=DE")]
    [InlineData("CN=OpcUaGdsPush Test Server, O=opcua-gds-push, DC=localhost", "CN=OpcUaGdsPush Test Server/O=opcua-gds-push/DC=localhost")]
    [InlineData("CN=Line 1, OU=Pressing, O=\"Example, Inc.\", L=Berlin, ST=BE, C=DE", "CN=Line 1/OU=Pressing/O=Example, Inc./L=Berlin/ST=BE/C=DE")]
    [InlineData("CN=Press 4", "CN=Press 4")]
    public void UsesTheSlashSeparatedFormOfOpcUaPart12(string distinguishedName, string expected) =>
        Assert.Equal(expected, SubjectNames.ToOpcUaFormat(distinguishedName));

    [Theory]
    [InlineData("CN=Press 4+SERIALNUMBER=1, O=Example")] // multi-valued component
    [InlineData("CN=Press 4, E=admin@example.test")] // attribute OPC UA servers do not accept
    [InlineData("CN=Press/4, O=Example")] // '/' would split the value
    [InlineData("CN=\"a=b\", O=Example")]
    [InlineData("Press 4")]
    public void RejectsNamesThatCannotBeRequested(string distinguishedName) =>
        Assert.Throws<ArgumentException>(() => SubjectNames.ToOpcUaFormat(distinguishedName));
}
