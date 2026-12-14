using System.Diagnostics;
using Serilog;
using CUE4Parse.UE4.Versions;
using CUE4Parse.UE4.Objects.Core.Misc;
using CUE4Parse.Encryption.Aes;
using CUE4Parse.FileProvider;
using CUE4Parse.MappingsProvider.Usmap;
using CUE4Parse.UE4.Assets.Exports.Texture;
using CUE4Parse.UE4.Assets.Exports.Engine;
using CUE4Parse.UE4.Assets.Exports.SkeletalMesh;
using CUE4Parse_Conversion;
using CUE4Parse_Conversion.Exporters;
using CUE4Parse_Conversion.Options;
using CUE4Parse_Conversion.Textures;

//
// NTE / UE5 SkeletalMesh 批量导出器
//   dotnet run -- <io目录> <输出目录> <usmap路径> [--all|--player|--monster] [--no-tex]
//
static class Program
{
    const string KEY = "c09b98c5b96110ffe43ecb8d38422facd7ca967655412eed0e530304690f2f1c";

    static async Task<int> Main(string[] args)
    {
        // usmap 单独校验模式：dotnet run -- --verify-usmap <usmap路径>
        if (args.Length >= 2 && args[0] == "--verify-usmap")
        {
            var path = args[1];
            try
            {
                var mp = new FileUsmapTypeMappingsProvider(path, StringComparer.OrdinalIgnoreCase);
                var tm = mp.MappingsForGame;
                Console.WriteLine($"[OK] usmap 加载成功: {new FileInfo(path).Length:N0} B, 类型数={tm?.Types.Count}");
                if (tm != null)
                {
                    foreach (var kv in tm.Types.Take(3))
                    {
                        var plist = string.Join(",", kv.Value.Properties.Values.Select(x => x.Name).Take(12));
                        Console.WriteLine($"  {kv.Key,-28} props={kv.Value.Properties.Count,-4} [{plist}]");
                    }
                    foreach (var t in new[] { "SkinnedMeshComponent", "SkeletalMesh", "Skeleton", "ActorComponent", "SceneComponent" })
                    {
                        if (tm.Types.TryGetValue(t, out var st))
                            Console.WriteLine($"  [HIT] {t,-24} props={st.Properties.Count,-4} super={st.SuperType ?? "<null>"}");
                        else
                            Console.WriteLine($"  [MISS] {t}");
                    }
                }
            }
            catch (Exception e)
            {
                Console.WriteLine($"[FAIL] {e.GetType().Name}: {e.Message}");
                Console.WriteLine(e.StackTrace);
                return 1;
            }
            return 0;
        }

        // 包信息: dotnet run -- --info <ioDir> <assetSubstring>
        if (args.Length >= 3 && args[0] == "--info")
        {
            var nio = args[1]; var npat = args[2];
            Log.Logger = new LoggerConfiguration().MinimumLevel.Fatal().CreateLogger();
            var np = new DefaultFileProvider(nio, SearchOption.TopDirectoryOnly,
                new VersionContainer(EGame.GAME_NevernessToEverness, ETexturePlatform.DesktopMobile), StringComparer.OrdinalIgnoreCase);
            np.UseLazyPackageSerialization = false;
            np.Initialize();
            np.SubmitKey(new FGuid(), new FAesKey(KEY));
            np.Mount();
            if (args.Length > 3 && File.Exists(args[3]))
                np.MappingsContainer = new FileUsmapTypeMappingsProvider(args[3], StringComparer.OrdinalIgnoreCase);
            var nkey = np.Files.Keys.FirstOrDefault(k => k.Contains(npat, StringComparison.OrdinalIgnoreCase));
            if (nkey == null) { Console.WriteLine("asset not found: " + npat); return 1; }
            var npkg = np.LoadPackage(nkey);
            var nt = npkg.GetType();
            Console.WriteLine($"pkg={nkey}");
            foreach (var p in nt.GetProperties())
            {
                object? v = null;
                try { v = p.GetValue(npkg); } catch { }
                var tn = v?.GetType().Name ?? "null";
                if (v is System.Collections.ICollection c)
                    Console.WriteLine($"  {p.Name}: {tn} count={c.Count}");
                else
                    Console.WriteLine($"  {p.Name}: {tn} = {v}");
            }
            // 尝试从 Summary 拿 ImportMap / NameMap
            try
            {
                dynamic dnpkg = npkg;
                var nm2 = dnpkg.NameMap;
                int nc = (int) nm2.Length;
                Console.WriteLine($"  NameMap[{nc}]:");
                for (int i = 0; i < nc; i++)
                    Console.WriteLine($"    [{i}] {nm2.GetValue(i)?.Name}");
            }
            catch (Exception ex) { Console.WriteLine("  namemap err " + ex.Message); }
            var sum = nt.GetProperty("Summary")?.GetValue(npkg);
            if (sum != null)
            {
                foreach (var f in sum.GetType().GetFields())
                {
                    var v = f.GetValue(sum);
                    if (v is System.Collections.ICollection c2)
                    {
                        Console.WriteLine($"  Summary.{f.Name}: {f.FieldType.Name} count={c2.Count}");
                        int i = 0;
                        foreach (var it in c2)
                        {
                            if (i++ > 40) { Console.WriteLine("    ..."); break; }
                            Console.WriteLine($"    [{i - 1}] {it}");
                        }
                    }
                }
            }
            return 0;
        }

        // 原始包 dump: dotnet run -- --dump <ioDir> <assetSubstring> <outFile>
        if (args.Length >= 4 && args[0] == "--dump")
        {
            var dio = args[1]; var dpat = args[2]; var dout = args[3];
            Log.Logger = new LoggerConfiguration().MinimumLevel.Fatal().CreateLogger();
            var dp = new DefaultFileProvider(dio, SearchOption.TopDirectoryOnly,
                new VersionContainer(EGame.GAME_NevernessToEverness, ETexturePlatform.DesktopMobile), StringComparer.OrdinalIgnoreCase);
            dp.UseLazyPackageSerialization = false;
            dp.Initialize();
            dp.SubmitKey(new FGuid(), new FAesKey(KEY));
            dp.Mount();
            var dkey = dp.Files.Keys.FirstOrDefault(k => k.Contains(dpat, StringComparison.OrdinalIgnoreCase));
            if (dkey == null) { Console.WriteLine("asset not found: " + dpat); return 1; }
            var dbytes = (byte[]) ((dynamic) dp.Files[dkey]).Read();
            File.WriteAllBytes(dout, dbytes);
            Console.WriteLine($"{dkey} -> {dout} ({dbytes.Length:N0} B)");
            return 0;
        }

        // header 探针: dotnet run -- --hdr <ioDir> <usmap> <assetPath> [exportIndex]
        if (args.Length >= 4 && args[0] == "--hdr")
        {
            var hio = args[1]; var hus = args[2]; var hpath = args[3];
            int hi = args.Length > 4 ? int.Parse(args[4]) : 0;
            Log.Logger = new LoggerConfiguration().MinimumLevel.Error().WriteTo.Console().CreateLogger();
            var hp = new DefaultFileProvider(hio, SearchOption.TopDirectoryOnly,
                new VersionContainer(EGame.GAME_NevernessToEverness, ETexturePlatform.DesktopMobile), StringComparer.OrdinalIgnoreCase);
            hp.UseLazyPackageSerialization = false;
            hp.Initialize();
            hp.SubmitKey(new FGuid(), new FAesKey(KEY));
            hp.Mount();
            hp.MappingsContainer = new FileUsmapTypeMappingsProvider(hus, StringComparer.OrdinalIgnoreCase);
            var key = hp.Files.Keys.FirstOrDefault(k => k.Contains(hpath, StringComparison.OrdinalIgnoreCase));
            if (key == null) { Console.WriteLine("asset not found: " + hpath); return 1; }
            var pkg = hp.LoadPackage(key);
            dynamic dpkg = pkg;
            var em = (Array) dpkg.ExportMap;
            int ecnt = em.Length;
            var pkgType = pkg.GetType();
            Console.WriteLine($"pkg={key} exports={ecnt}  impl={pkgType.FullName}");
            Console.WriteLine("  pkg props: " + string.Join(", ", pkgType.GetProperties().Select(p => p.Name + ":" + p.PropertyType.Name)));

            static object? Pick(object o, string[] names)
            {
                var t = o.GetType();
                foreach (var n in names)
                {
                    var f = t.GetField(n, System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                    if (f != null) return f.GetValue(o);
                    var p = t.GetProperty(n, System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                    if (p != null) return p.GetValue(o);
                }
                return null;
            }

            var e0 = em.GetValue(hi)!;
            Console.WriteLine("  entry type: " + e0.GetType().FullName);
            foreach (var f in e0.GetType().GetFields())
                Console.WriteLine($"    field {f.FieldType.Name} {f.Name} = {f.GetValue(e0)}");

            var bytes = (byte[]) ((dynamic) hp.Files[key]).Read();
            Console.WriteLine($"  raw package bytes = {bytes.Length:N0}");
            File.WriteAllBytes(@"C:\Users\20751\Desktop\绝区0\异环UE5\work\pkg.bin", bytes);
            Console.WriteLine("  dumped -> ...\\异环UE5\\work\\pkg.bin");

            // 找 IoPackage 内部持有的 FArchive（字段或属性）
            object? arcObj = null;
            foreach (var f in pkgType.GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance))
                if (typeof(CUE4Parse.UE4.Readers.FArchive).IsAssignableFrom(f.FieldType)) { arcObj = f.GetValue(pkg); Console.WriteLine($"  archive field: {f.Name}"); break; }
            if (arcObj == null)
                foreach (var p in pkgType.GetProperties(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance))
                    if (typeof(CUE4Parse.UE4.Readers.FArchive).IsAssignableFrom(p.PropertyType)) { arcObj = p.GetValue(pkg); Console.WriteLine($"  archive prop: {p.Name}"); break; }
            var arc = (CUE4Parse.UE4.Readers.FArchive?) arcObj;
            Console.WriteLine($"  archive = {arc?.GetType().FullName ?? "<null>"} len={arc?.Length}");

            // 找最大的 export 并 dump 其原始字节
            int bigI = -1; long bigS = -1, bigO = 0;
            for (int i = 0; i < ecnt; i++)
            {
                var e = em.GetValue(i)!;
                long o1 = Convert.ToInt64(Pick(e, new[] { "CookedSerialOffset", "SerialOffset", "Offset" }));
                long s1 = Convert.ToInt64(Pick(e, new[] { "CookedSerialSize", "SerialSize" }));
                if (s1 > bigS) { bigS = s1; bigO = o1; bigI = i; }
            }
            Console.WriteLine($"  largest export [{bigI}] offset={bigO} size={bigS}");
            if (arc != null)
            {
                arc.Position = bigO;
                var eb = arc.ReadBytes((int) Math.Min(bigS, 64));
                Console.WriteLine("  provider bytes @offset: " + Convert.ToHexString(eb));
                File.WriteAllBytes(@"C:\Users\20751\Desktop\绝区0\异环UE5\work\export.bin", arc.ReadBytes(0));
            }
            Console.WriteLine("  pkg.bin bytes  @offset: " + Convert.ToHexString(bytes, (int) bigO, 64));
            var nameMap = (Array) ((dynamic) pkg).NameMap;
            Console.WriteLine($"  nameMap len={nameMap.Length}");
            for (int i = 0; i < ecnt; i++)
            {
                var e = em.GetValue(i)!;
                long o1 = Convert.ToInt64(Pick(e, new[] { "CookedSerialOffset", "SerialOffset", "Offset" }));
                long s1 = Convert.ToInt64(Pick(e, new[] { "CookedSerialSize", "SerialSize" }));
                object mn = Pick(e, new[] { "ObjectName" })!;
                uint mi = Convert.ToUInt32(Pick(mn, new[] { "Index" }));
                string? nmstr = null;
                int k = (int) (mi & 0x3FFFFFFF);
                if (k >= 0 && k < nameMap.Length) nmstr = (string) ((dynamic) nameMap.GetValue(k)!).Name;
                Console.WriteLine($"  [{i}] {nmstr ?? "?"} offset={o1} size={s1} rawIdx={mi}");
            }
            return 0;
        }

        if (args.Length < 3)
        {
            Console.WriteLine("usage: dotnet run -- <ioDir> <outDir> <usmap> [--all|--player|--monster] [--no-tex]");
            Console.WriteLine("       dotnet run -- --verify-usmap <usmap>");
            Console.WriteLine("       dotnet run -- --probe <ioDir> <usmap> <substr> [n]");
            Console.WriteLine("       dotnet run -- --hdr <ioDir> <usmap> <assetPath> [exportIndex]");
            return 2;
        }
        // 探针模式: dotnet run -- --probe <ioDir> <usmap> <assetPathSubstring> [n]
        if (args[0] == "--files")
        {
            var pio = args[1]; var pat = args[2];
            var pp = new DefaultFileProvider(pio, SearchOption.TopDirectoryOnly,
                new VersionContainer(EGame.GAME_NevernessToEverness, ETexturePlatform.DesktopMobile), StringComparer.OrdinalIgnoreCase);
            pp.UseLazyPackageSerialization = false;
            pp.Initialize();
            pp.SubmitKey(new FGuid(), new FAesKey(KEY));
            pp.Mount();
            var hits = pp.Files.Keys.Where(k => k.Contains(pat, StringComparison.OrdinalIgnoreCase)).OrderBy(k => k).ToList();
            Console.WriteLine($"mounted {pp.Files.Count}, match '{pat}' -> {hits.Count}");
            foreach (var h in hits)
            {
                var gf = pp.Files[h];
                Console.WriteLine($"  {h}  size={gf.Size:N0}");
            }
            return 0;
        }
        // 贴图探针/解码: dotnet run -- --tex <ioDir> <usmap> <substr> [outDir] [n]
        if (args[0] == "--tex")
        {
            var tio = args[1]; var tus = args[2]; var tpat = args[3];
            var tout = args.Length > 4 && !args[4].StartsWith("--") ? args[4] : @"C:\Users\20751\Desktop\绝区0\异环UE5\work\tex_out";
            int tlim = args.Length > 5 ? int.Parse(args[5]) : 1000;
            Log.Logger = new LoggerConfiguration().MinimumLevel.Error().WriteTo.Console().CreateLogger();
            var tp = new DefaultFileProvider(tio, SearchOption.TopDirectoryOnly,
                new VersionContainer(EGame.GAME_NevernessToEverness, ETexturePlatform.DesktopMobile), StringComparer.OrdinalIgnoreCase);
            tp.UseLazyPackageSerialization = false;
            tp.Initialize();
            tp.SubmitKey(new FGuid(), new FAesKey(KEY));
            tp.Mount();
            tp.MappingsContainer = new FileUsmapTypeMappingsProvider(tus, StringComparer.OrdinalIgnoreCase);
            var tkeys = tp.Files.Keys
                .Where(k => k.Contains(tpat, StringComparison.OrdinalIgnoreCase) && k.EndsWith(".uasset", StringComparison.OrdinalIgnoreCase))
                .OrderBy(k => k).Take(tlim).ToList();
            Console.WriteLine($"mounted {tp.Files.Count}, tex probe '{tpat}' -> {tkeys.Count}");
            Directory.CreateDirectory(tout);

            var topts = new ExportOptions(meshFormat: EMeshFormat.Gltf2, textureFormat: ETextureFormat.Png, exportMaterials: true);
            int tok = 0, tfail = 0;
            foreach (var k in tkeys)
            {
                try
                {
                    var pkg = tp.LoadPackage(k);
                    var utx = pkg.GetExports().OfType<UTexture>().FirstOrDefault();
                    if (utx == null) { Console.WriteLine($"[SKIP] {k}"); tfail++; continue; }

                    var pd = utx.PlatformData;
                    var mips = pd?.Mips;
                    Console.WriteLine($"[TEX] {Path.GetFileName(k)}  {utx.ExportType} {pd?.SizeX}x{pd?.SizeY} " +
                                      $"packed={pd?.PackedData} fmt={utx.Format} firstMip={pd?.FirstMipToSerialize} mips={mips?.Length}");
                    if (mips != null)
                        for (var i = 0; i < mips.Length && i < 4; i++)
                            Console.WriteLine($"        mip{i} {mips[i].SizeX}x{mips[i].SizeY}x{mips[i].SizeZ} bulk={mips[i].BulkData?.Data?.Length}");

                    var ct = utx.Decode(topts);
                    if (ct == null) { Console.WriteLine("        [decode=null]"); tfail++; continue; }
                    var bytes = ct.Encode(topts, out var ext);
                    var of = Path.Combine(tout, Path.GetFileNameWithoutExtension(k) + "." + ext);
                    File.WriteAllBytes(of, bytes);
                    Console.WriteLine($"        -> {Path.GetFileName(of)} ({ct.Width}x{ct.Height} {bytes.Length:N0} B)");
                    tok++;
                }
                catch (Exception e) { Console.WriteLine($"[FAIL] {k}: {e.GetType().Name} {e.Message.Split('\n')[0]}"); tfail++; }
            }
            Console.WriteLine($"DONE tex ok={tok} fail={tfail} -> {tout}");
            return 0;
        }

        if (args[0] == "--probe")
        {            var pio = args[1]; var pus = args[2]; var pat = args[3];
            int lim = args.Length > 4 ? int.Parse(args[4]) : 5;
            Log.Logger = new LoggerConfiguration().MinimumLevel.Error().WriteTo.Console().CreateLogger();
            var pp = new DefaultFileProvider(pio, SearchOption.TopDirectoryOnly,
                new VersionContainer(EGame.GAME_NevernessToEverness, ETexturePlatform.DesktopMobile), StringComparer.OrdinalIgnoreCase);
            pp.UseLazyPackageSerialization = false;
            pp.Initialize();
            pp.SubmitKey(new FGuid(), new FAesKey(KEY));
            pp.Mount();
            pp.MappingsContainer = new FileUsmapTypeMappingsProvider(pus, StringComparer.OrdinalIgnoreCase);
            var hits = pp.Files.Keys.Where(k => k.Contains(pat, StringComparison.OrdinalIgnoreCase) && k.EndsWith(".uasset", StringComparison.OrdinalIgnoreCase)).OrderBy(k => k).Take(lim).ToList();
            Console.WriteLine($"mounted {pp.Files.Count}, probe '{pat}' -> {hits.Count}");
            foreach (var h in hits)
            {
                try
                {
                    var pkg = pp.LoadPackage(h);
                    var ex = pkg.GetExports().ToList();
                    var desc = string.Join(",", ex.Select(x => x.ExportType).Distinct());
                    try
                    {
                        var c0 = ex[0];
                        var cl = c0.Class;
                        desc += $"  class={cl?.Name} super={cl?.Super?.Name}";
                    }
                    catch (Exception ce) { desc += $"  [class? {ce.GetType().Name}]"; }
                    Console.WriteLine($"[OK]   {h}  exports={ex.Count} [{desc}]");
                }
                catch (Exception e) { Console.WriteLine($"[FAIL] {h}: {e.GetType().Name} {e.Message.Split('\n')[0]}"); }
            }
            return 0;
        }
        var ioDir = args[0];
        var outDirRoot = args[1];
        var usmap = args[2];
        bool all = args.Contains("--all");
        bool player = args.Contains("--player") || all;
        bool monster = args.Contains("--monster") || all;
        bool tex = !args.Contains("--no-tex");

        Log.Logger = new LoggerConfiguration().MinimumLevel.Error().WriteTo.Console().CreateLogger();
        if (!File.Exists(usmap)) { Console.WriteLine("usmap not found: " + usmap); return 1; }

        var provider = new DefaultFileProvider(ioDir, SearchOption.TopDirectoryOnly,
            new VersionContainer(EGame.GAME_NevernessToEverness, ETexturePlatform.DesktopMobile), StringComparer.OrdinalIgnoreCase);
        provider.UseLazyPackageSerialization = false;
        provider.Initialize();
        provider.SubmitKey(new FGuid(), new FAesKey(KEY));
        provider.Mount();
        provider.MappingsContainer = new FileUsmapTypeMappingsProvider(usmap, StringComparer.OrdinalIgnoreCase);
        Console.WriteLine($"mounted {provider.Files.Count} files, usmap {new FileInfo(usmap).Length:N0} B");

        var targets = provider.Files.Keys
            .Where(k => k.EndsWith("_skin.uasset", StringComparison.OrdinalIgnoreCase))
            .Where(k => !k.Contains("/Weapon", StringComparison.OrdinalIgnoreCase))
            .Where(k => !args.Any(a => a.StartsWith("--only=")) || args.Where(a => a.StartsWith("--only=")).Any(a => k.Contains(a[7..], StringComparison.OrdinalIgnoreCase)))
            .Where(k => all
                || args.Any(a => a.StartsWith("--only="))
                || (player && k.Contains("/Characters/Player/"))
                || (monster && k.Contains("/Characters/Monster/")))
            .OrderBy(k => k).ToList();
        Console.WriteLine($"targets: {targets.Count}");

        var opts = new ExportOptions(meshFormat: EMeshFormat.Gltf2,
            textureFormat: tex ? ETextureFormat.Png : ETextureFormat.Png,
            exportMaterials: tex, exportMorphTargets: false);
        int ok = 0, fail = 0;
        var sw = Stopwatch.StartNew();
        foreach (var path in targets)
        {
            var name = Path.GetFileNameWithoutExtension(path);
            var od = Directory.CreateDirectory(Path.Combine(outDirRoot, name));
            try
            {
                var pkg = provider.LoadPackage(path);
                var sm = pkg.GetExports().OfType<USkeletalMesh>().FirstOrDefault();
                if (sm == null) { Console.WriteLine($"[SKIP] {name}"); fail++; continue; }
                if (sm.LODModels == null) { Console.WriteLine($"[EMPTY] {name} (mappings?)"); fail++; continue; }
                var session = new ExportSession(null);
                session.Add(new SkinnedAssetExporter(sm));
                await session.RunAsync(od.FullName, opts, null, CancellationToken.None);
                var n = od.GetFiles("*", SearchOption.AllDirectories).Length;
                Console.WriteLine($"[OK] {name,-46} lod={sm.LODModels.Length,-2} v0={sm.LODModels[0].NumVertices,-6} files={n}");
                ok++;
            }
            catch (Exception e)
            {
                Console.WriteLine($"[FAIL] {name}: {e.GetType().Name} {e.Message}");
                fail++;
            }
        }
        Console.WriteLine($"\nDONE ok={ok} fail={fail} in {sw.Elapsed.TotalMinutes:F1} min -> {outDirRoot}");
        return fail == 0 ? 0 : 1;
    }
}
