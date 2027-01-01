"""Generates apple/Lacre.xcodeproj (Xcode 16+ format, synchronized folders).

Usage: python3 scripts/gen_xcodeproj.py apple

Two targets: the app, and the Mail extension (LacreMail.appex) embedded in it. Source files are picked up from the synchronized folder, so adding a
.swift file needs no regeneration; adding a target does.
IDs are stable hashes, so regenerating gives the same project."""
import hashlib, os, sys

def oid(name):  # stable 24-hex IDs
    return hashlib.sha1(name.encode()).hexdigest()[:24].upper()

I = {k: oid("lacre." + k) for k in """
project projcfglist projdebug projrelease
target targetcfglist targetdebug targetrelease
product maingroup productsgroup syncgroup entitlements
sources frameworks resources
pkgref pkgprod pkgbuildfile
mail mailcfglist maildebug mailrelease mailproduct mailsyncgroup mailentitlements mailinfoplist
mailsources mailframeworks mailresources embedphase embedfile maildep mailproxy
mailpkgprod mailpkgbuildfile
""".split()}

common_target = '''				ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
				ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME = AccentColor;
				CODE_SIGN_ENTITLEMENTS = "Lacre$(LACRE_ENTITLEMENTS).entitlements";
				CODE_SIGN_IDENTITY = "-";
				CODE_SIGN_STYLE = Automatic;
				COMBINE_HIDPI_IMAGES = YES;
				CURRENT_PROJECT_VERSION = 23;
				DEVELOPMENT_TEAM = "";
				ENABLE_APP_SANDBOX = YES;
				ENABLE_HARDENED_RUNTIME = YES;
				ENABLE_PREVIEWS = YES;
				ENABLE_USER_SELECTED_FILES = readwrite;
				GENERATE_INFOPLIST_FILE = YES;
				INFOPLIST_FILE = "Lacre-Info.plist";
				INFOPLIST_KEY_CFBundleDisplayName = Lacre;
				INFOPLIST_KEY_LSApplicationCategoryType = "public.app-category.utilities";
				INFOPLIST_KEY_NSHumanReadableCopyright = "Copyright © 2026 Afonso Arriaga";
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/../Frameworks",
				);
				MACOSX_DEPLOYMENT_TARGET = 26.0;
				MARKETING_VERSION = "2.2";
				PRODUCT_BUNDLE_IDENTIFIER = io.github.afonsoarriaga.Lacre;
				PRODUCT_NAME = Lacre;
				SWIFT_APPROACHABLE_CONCURRENCY = YES;
				SWIFT_DEFAULT_ACTOR_ISOLATION = MainActor;
				SWIFT_EMIT_LOC_STRINGS = YES;
				SWIFT_STRICT_CONCURRENCY = complete;
				SWIFT_VERSION = 6.0;
'''

common_mail = '''				APPLICATION_EXTENSION_API_ONLY = YES;
				CODE_SIGN_ENTITLEMENTS = "LacreMail$(LACRE_ENTITLEMENTS).entitlements";
				CODE_SIGN_IDENTITY = "-";
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 23;
				DEVELOPMENT_TEAM = "";
				ENABLE_APP_SANDBOX = YES;
				ENABLE_HARDENED_RUNTIME = YES;
				GENERATE_INFOPLIST_FILE = YES;
				INFOPLIST_FILE = "LacreMail-Info.plist";
				INFOPLIST_KEY_CFBundleDisplayName = Lacre;
				INFOPLIST_KEY_NSHumanReadableCopyright = "Copyright © 2026 Afonso Arriaga";
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/../Frameworks",
					"@executable_path/../../../../Frameworks",
				);
				MACOSX_DEPLOYMENT_TARGET = 26.0;
				MARKETING_VERSION = "2.2";
				PRODUCT_BUNDLE_IDENTIFIER = io.github.afonsoarriaga.Lacre.Mail;
				PRODUCT_NAME = LacreMail;
				SKIP_INSTALL = YES;
				SWIFT_EMIT_LOC_STRINGS = YES;
				SWIFT_STRICT_CONCURRENCY = complete;
				SWIFT_VERSION = 6.0;
'''

common_project = '''				ALWAYS_SEARCH_USER_PATHS = NO;
				ASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS = YES;
				CLANG_ENABLE_MODULES = YES;
				CLANG_ENABLE_OBJC_ARC = YES;
				ENABLE_STRICT_OBJC_MSGSEND = YES;
				ENABLE_USER_SCRIPT_SANDBOXING = YES;
				GCC_NO_COMMON_BLOCKS = YES;
				LOCALIZATION_PREFERS_STRING_CATALOGS = YES;
				MACOSX_DEPLOYMENT_TARGET = 26.0;
				SDKROOT = macosx;
'''

pbx = f'''// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 77;
	objects = {{

/* Begin PBXBuildFile section */
		{I["pkgbuildfile"]} /* LacreCore in Frameworks */ = {{isa = PBXBuildFile; productRef = {I["pkgprod"]} /* LacreCore */; }};
		{I["mailpkgbuildfile"]} /* LacreCore in Frameworks */ = {{isa = PBXBuildFile; productRef = {I["mailpkgprod"]} /* LacreCore */; }};
		{I["embedfile"]} /* LacreMail.appex in Embed Foundation Extensions */ = {{isa = PBXBuildFile; fileRef = {I["mailproduct"]} /* LacreMail.appex */; settings = {{ATTRIBUTES = (RemoveHeadersOnCopy, ); }}; }};
/* End PBXBuildFile section */

/* Begin PBXContainerItemProxy section */
		{I["mailproxy"]} /* PBXContainerItemProxy */ = {{
			isa = PBXContainerItemProxy;
			containerPortal = {I["project"]} /* Project object */;
			proxyType = 1;
			remoteGlobalIDString = {I["mail"]};
			remoteInfo = LacreMail;
		}};
/* End PBXContainerItemProxy section */

/* Begin PBXCopyFilesBuildPhase section */
		{I["embedphase"]} /* Embed Foundation Extensions */ = {{
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "";
			dstSubfolderSpec = 13;
			files = (
				{I["embedfile"]} /* LacreMail.appex in Embed Foundation Extensions */,
			);
			name = "Embed Foundation Extensions";
			runOnlyForDeploymentPostprocessing = 0;
		}};
/* End PBXCopyFilesBuildPhase section */

/* Begin PBXFileReference section */
		{I["entitlements"]} /* Lacre.entitlements */ = {{isa = PBXFileReference; lastKnownFileType = text.plist.entitlements; path = Lacre.entitlements; sourceTree = "<group>"; }};
		{I["product"]} /* Lacre.app */ = {{isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Lacre.app; sourceTree = BUILT_PRODUCTS_DIR; }};
		{I["mailentitlements"]} /* LacreMail.entitlements */ = {{isa = PBXFileReference; lastKnownFileType = text.plist.entitlements; path = LacreMail.entitlements; sourceTree = "<group>"; }};
		{I["mailinfoplist"]} /* LacreMail-Info.plist */ = {{isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = "LacreMail-Info.plist"; sourceTree = "<group>"; }};
		{I["mailproduct"]} /* LacreMail.appex */ = {{isa = PBXFileReference; explicitFileType = "wrapper.app-extension"; includeInIndex = 0; path = LacreMail.appex; sourceTree = BUILT_PRODUCTS_DIR; }};
/* End PBXFileReference section */

/* Begin PBXFileSystemSynchronizedRootGroup section */
		{I["syncgroup"]} /* Lacre */ = {{
			isa = PBXFileSystemSynchronizedRootGroup;
			path = Lacre;
			sourceTree = "<group>";
		}};
		{I["mailsyncgroup"]} /* LacreMail */ = {{
			isa = PBXFileSystemSynchronizedRootGroup;
			path = LacreMail;
			sourceTree = "<group>";
		}};
/* End PBXFileSystemSynchronizedRootGroup section */

/* Begin PBXFrameworksBuildPhase section */
		{I["frameworks"]} /* Frameworks */ = {{
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
				{I["pkgbuildfile"]} /* LacreCore in Frameworks */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		{I["mailframeworks"]} /* Frameworks */ = {{
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
				{I["mailpkgbuildfile"]} /* LacreCore in Frameworks */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
/* End PBXFrameworksBuildPhase section */

/* Begin PBXGroup section */
		{I["maingroup"]} = {{
			isa = PBXGroup;
			children = (
				{I["syncgroup"]} /* Lacre */,
				{I["entitlements"]} /* Lacre.entitlements */,
				{I["mailsyncgroup"]} /* LacreMail */,
				{I["mailentitlements"]} /* LacreMail.entitlements */,
				{I["mailinfoplist"]} /* LacreMail-Info.plist */,
				{I["productsgroup"]} /* Products */,
			);
			sourceTree = "<group>";
		}};
		{I["productsgroup"]} /* Products */ = {{
			isa = PBXGroup;
			children = (
				{I["product"]} /* Lacre.app */,
				{I["mailproduct"]} /* LacreMail.appex */,
			);
			name = Products;
			sourceTree = "<group>";
		}};
/* End PBXGroup section */

/* Begin PBXNativeTarget section */
		{I["target"]} /* Lacre */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = {I["targetcfglist"]} /* Build configuration list for PBXNativeTarget "Lacre" */;
			buildPhases = (
				{I["sources"]} /* Sources */,
				{I["frameworks"]} /* Frameworks */,
				{I["resources"]} /* Resources */,
				{I["embedphase"]} /* Embed Foundation Extensions */,
			);
			buildRules = (
			);
			dependencies = (
				{I["maildep"]} /* PBXTargetDependency */,
			);
			fileSystemSynchronizedGroups = (
				{I["syncgroup"]} /* Lacre */,
			);
			name = Lacre;
			packageProductDependencies = (
				{I["pkgprod"]} /* LacreCore */,
			);
			productName = Lacre;
			productReference = {I["product"]} /* Lacre.app */;
			productType = "com.apple.product-type.application";
		}};
		{I["mail"]} /* LacreMail */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = {I["mailcfglist"]} /* Build configuration list for PBXNativeTarget "LacreMail" */;
			buildPhases = (
				{I["mailsources"]} /* Sources */,
				{I["mailframeworks"]} /* Frameworks */,
				{I["mailresources"]} /* Resources */,
			);
			buildRules = (
			);
			dependencies = (
			);
			fileSystemSynchronizedGroups = (
				{I["mailsyncgroup"]} /* LacreMail */,
			);
			name = LacreMail;
			packageProductDependencies = (
				{I["mailpkgprod"]} /* LacreCore */,
			);
			productName = LacreMail;
			productReference = {I["mailproduct"]} /* LacreMail.appex */;
			productType = "com.apple.product-type.app-extension";
		}};
/* End PBXNativeTarget section */

/* Begin PBXProject section */
		{I["project"]} /* Project object */ = {{
			isa = PBXProject;
			attributes = {{
				BuildIndependentTargetsInParallel = 1;
				LastSwiftUpdateCheck = 2720;
				LastUpgradeCheck = 2720;
				TargetAttributes = {{
					{I["target"]} = {{
						CreatedOnToolsVersion = 27.2;
					}};
					{I["mail"]} = {{
						CreatedOnToolsVersion = 27.2;
					}};
				}};
			}};
			buildConfigurationList = {I["projcfglist"]} /* Build configuration list for PBXProject "Lacre" */;
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (
				en,
				Base,
			);
			mainGroup = {I["maingroup"]};
			minimizedProjectReferenceProxies = 1;
			packageReferences = (
				{I["pkgref"]} /* XCLocalSwiftPackageReference "LacreKit" */,
			);
			preferredProjectObjectVersion = 77;
			productRefGroup = {I["productsgroup"]} /* Products */;
			projectDirPath = "";
			projectRoot = "";
			targets = (
				{I["target"]} /* Lacre */,
				{I["mail"]} /* LacreMail */,
			);
		}};
/* End PBXProject section */

/* Begin PBXResourcesBuildPhase section */
		{I["resources"]} /* Resources */ = {{
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		{I["mailresources"]} /* Resources */ = {{
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
/* End PBXResourcesBuildPhase section */

/* Begin PBXSourcesBuildPhase section */
		{I["sources"]} /* Sources */ = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
		{I["mailsources"]} /* Sources */ = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
/* End PBXSourcesBuildPhase section */

/* Begin PBXTargetDependency section */
		{I["maildep"]} /* PBXTargetDependency */ = {{
			isa = PBXTargetDependency;
			target = {I["mail"]} /* LacreMail */;
			targetProxy = {I["mailproxy"]} /* PBXContainerItemProxy */;
		}};
/* End PBXTargetDependency section */

/* Begin XCBuildConfiguration section */
		{I["projdebug"]} /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
{common_project}				COPY_PHASE_STRIP = NO;
				DEBUG_INFORMATION_FORMAT = dwarf;
				ENABLE_TESTABILITY = YES;
				GCC_OPTIMIZATION_LEVEL = 0;
				ONLY_ACTIVE_ARCH = YES;
				SWIFT_ACTIVE_COMPILATION_CONDITIONS = "DEBUG $(inherited)";
				SWIFT_OPTIMIZATION_LEVEL = "-Onone";
			}};
			name = Debug;
		}};
		{I["projrelease"]} /* Release */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
{common_project}				CODE_SIGN_INJECT_BASE_ENTITLEMENTS = NO;
				COPY_PHASE_STRIP = NO;
				DEAD_CODE_STRIPPING = YES;
				DEBUG_INFORMATION_FORMAT = "dwarf-with-dsym";
				DEPLOYMENT_POSTPROCESSING = YES;
				LD_EXPORT_SYMBOLS = NO;
				STRIP_INSTALLED_PRODUCT = YES;
				SWIFT_COMPILATION_MODE = wholemodule;
			}};
			name = Release;
		}};
		{I["targetdebug"]} /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
{common_target}			}};
			name = Debug;
		}};
		{I["targetrelease"]} /* Release */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
{common_target}			}};
			name = Release;
		}};
		{I["maildebug"]} /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
{common_mail}			}};
			name = Debug;
		}};
		{I["mailrelease"]} /* Release */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
{common_mail}			}};
			name = Release;
		}};
/* End XCBuildConfiguration section */

/* Begin XCConfigurationList section */
		{I["projcfglist"]} /* Build configuration list for PBXProject "Lacre" */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (
				{I["projdebug"]} /* Debug */,
				{I["projrelease"]} /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		}};
		{I["targetcfglist"]} /* Build configuration list for PBXNativeTarget "Lacre" */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (
				{I["targetdebug"]} /* Debug */,
				{I["targetrelease"]} /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		}};
		{I["mailcfglist"]} /* Build configuration list for PBXNativeTarget "LacreMail" */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (
				{I["maildebug"]} /* Debug */,
				{I["mailrelease"]} /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		}};
/* End XCConfigurationList section */

/* Begin XCLocalSwiftPackageReference section */
		{I["pkgref"]} /* XCLocalSwiftPackageReference "LacreKit" */ = {{
			isa = XCLocalSwiftPackageReference;
			relativePath = LacreKit;
		}};
/* End XCLocalSwiftPackageReference section */

/* Begin XCSwiftPackageProductDependency section */
		{I["pkgprod"]} /* LacreCore */ = {{
			isa = XCSwiftPackageProductDependency;
			productName = LacreCore;
		}};
		{I["mailpkgprod"]} /* LacreCore */ = {{
			isa = XCSwiftPackageProductDependency;
			productName = LacreCore;
		}};
/* End XCSwiftPackageProductDependency section */
	}};
	rootObject = {I["project"]} /* Project object */;
}}
'''

scheme = f'''<?xml version="1.0" encoding="UTF-8"?>
<Scheme
   LastUpgradeVersion = "2720"
   version = "1.7">
   <BuildAction
      parallelizeBuildables = "YES"
      buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry
            buildForTesting = "YES"
            buildForRunning = "YES"
            buildForProfiling = "YES"
            buildForArchiving = "YES"
            buildForAnalyzing = "YES">
            <BuildableReference
               BuildableIdentifier = "primary"
               BlueprintIdentifier = "{I["target"]}"
               BuildableName = "Lacre.app"
               BlueprintName = "Lacre"
               ReferencedContainer = "container:Lacre.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <TestAction
      buildConfiguration = "Debug"
      selectedDebuggerIdentifier = "Xcode.DebuggerFoundation.Debugger.LLDB"
      selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB"
      shouldUseLaunchSchemeArgsEnv = "YES">
   </TestAction>
   <LaunchAction
      buildConfiguration = "Debug"
      selectedDebuggerIdentifier = "Xcode.DebuggerFoundation.Debugger.LLDB"
      selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB"
      launchStyle = "0"
      useCustomWorkingDirectory = "NO"
      ignoresPersistentStateOnLaunch = "NO"
      debugDocumentVersioning = "YES"
      debugServiceExtension = "internal"
      allowLocationSimulation = "YES">
      <BuildableProductRunnable
         runnableDebuggingMode = "0">
         <BuildableReference
            BuildableIdentifier = "primary"
            BlueprintIdentifier = "{I["target"]}"
            BuildableName = "Lacre.app"
            BlueprintName = "Lacre"
            ReferencedContainer = "container:Lacre.xcodeproj">
         </BuildableReference>
      </BuildableProductRunnable>
   </LaunchAction>
   <ProfileAction
      buildConfiguration = "Release"
      shouldUseLaunchSchemeArgsEnv = "YES"
      savedToolIdentifier = ""
      useCustomWorkingDirectory = "NO"
      debugDocumentVersioning = "YES">
      <BuildableProductRunnable
         runnableDebuggingMode = "0">
         <BuildableReference
            BuildableIdentifier = "primary"
            BlueprintIdentifier = "{I["target"]}"
            BuildableName = "Lacre.app"
            BlueprintName = "Lacre"
            ReferencedContainer = "container:Lacre.xcodeproj">
         </BuildableReference>
      </BuildableProductRunnable>
   </ProfileAction>
   <AnalyzeAction
      buildConfiguration = "Debug">
   </AnalyzeAction>
   <ArchiveAction
      buildConfiguration = "Release"
      revealArchiveInOrganizer = "YES">
   </ArchiveAction>
</Scheme>
'''

root = sys.argv[1]
proj = os.path.join(root, "Lacre.xcodeproj")
os.makedirs(os.path.join(proj, "xcshareddata", "xcschemes"), exist_ok=True)
open(os.path.join(proj, "project.pbxproj"), "w").write(pbx)
open(os.path.join(proj, "xcshareddata", "xcschemes", "Lacre.xcscheme"), "w").write(scheme)
print("wrote", proj)
