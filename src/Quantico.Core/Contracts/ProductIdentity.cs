using System.Reflection;

namespace Quantico;

/// <summary>Public product identity supplied by the shared build metadata.</summary>
public static class ProductIdentity
{
    private static readonly Assembly Assembly = typeof(ProductIdentity).Assembly;
    public static string Name { get; } = Assembly.GetCustomAttribute<AssemblyProductAttribute>()!.Product;
    public static string Description { get; } = Assembly.GetCustomAttribute<AssemblyDescriptionAttribute>()!.Description;
    public static string Company { get; } = Assembly.GetCustomAttribute<AssemblyCompanyAttribute>()!.Company;
    public static string Copyright { get; } = Assembly.GetCustomAttribute<AssemblyCopyrightAttribute>()!.Copyright;
    public static string Author { get; } = Metadata("Authors");
    public static string Repository { get; } = Metadata("RepositoryUrl");
    public static string License { get; } = Metadata("License");
    public static string DevelopmentStatus { get; } = Metadata("DevelopmentStatus");

    public static string LicenseText => Read("Quantico.License");
    public static string NoticesText => Read("Quantico.Notices");

    private static string Metadata(string key) =>
        Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().Single(item => item.Key == key).Value!;

    private static string Read(string name)
    {
        using var reader = new StreamReader(Assembly.GetManifestResourceStream(name)!);
        return reader.ReadToEnd();
    }
}
