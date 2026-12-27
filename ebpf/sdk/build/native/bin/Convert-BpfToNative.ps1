# Copyright (c) eBPF for Windows contributors
# SPDX-License-Identifier: MIT

<#
.SYNOPSIS
    Generate a native driver from a BPF program.

.DESCRIPTION
    This script generates a native driver (.sys file) from a BPF program. The native program can be used to load BPF
    programs into the kernel when Hypervisor-protected Code Integrity (HVCI) is enabled.

.PARAMETER FileName
    Specifies the name of the ELF file containing the BPF program.

.PARAMETER Type
    Specifies the type of the BPF program. Valid values include "xdp", "bind", "sockops", and other BPF program types.

.PARAMETER IncludeDir
    Specifies the directory containing the bpf2c include files.

.PARAMETER BinDir
    Specifies the directory containing the bpf2c binaries.

.PARAMETER OutDir
    Specifies the directory where the generated driver will be placed.

.PARAMETER Platform
    Specifies the target platform. Valid values include "x64".

.PARAMETER Configuration
    Specifies the build configuration. Valid values include "Release", "FuzzerDebug", and "Debug".

.PARAMETER SkipVerification
    Specifies whether to skip verification of the generated driver. This parameter is only supported for Debug builds.

.PARAMETER KernelMode
    Specifies whether to generate a kernel-mode driver. If this parameter is false, a user DLL will be generated.

.PARAMETER ResourceFile
    Specifies the path to a resource file to embed in the generated driver.

.EXAMPLE
    .\Convert-BpfToNative.ps1 -FileName bindmonitor

    This example generates a native driver from the BPF program bindmonitor.o.

.EXAMPLE
    .\Convert-BpfToNative.ps1 -FileName bindmonitor -Type bind

    This example generates a native driver from the BPF program bindmonitor.o. The
    program type is set to "bind".

.EXAMPLE
    .\Convert-BpfToNative.ps1 -FileName bindmonitor -Type bind -Configuration Debug

    This example generates a native driver from the BPF program bindmonitor.o. The program type is set to "bind".
    The driver is built in Debug configuration.

.EXAMPLE
    .\Convert-BpfToNative.ps1 -FileName bindmonitor -Type bind -Configuration Debug -KernelMode $false

    This example generates a user-mode DLL from the BPF program bindmonitor.o. The program type is set to "bind".
    The driver is built in Debug configuration.

.NOTES
    Author: eBPF for Windows contributors
    Website: https://github.com/microsoft/ebpf-for-windows

#>

param([parameter(Mandatory = $true)] [string] $FileName,
    [parameter(Mandatory = $false)] [string] $Type,
    [parameter(Mandatory = $false)] [string] $IncludeDir = "$PSScriptRoot\..\include",
    [parameter(Mandatory = $false)] [string] $BinDir = "$PSScriptRoot",
    [parameter(Mandatory = $false)] [string] $OutDir = "$PWD",
    [parameter(Mandatory = $false)] [string] $Platform = "x64",
    [ValidateSet("Release", "NativeOnlyRelease", "FuzzerDebug", "Debug", "NativeOnlyDebug")][parameter(Mandatory = $false)] [string] $Configuration = "Release",
    [parameter(Mandatory = $false)] [bool] $SkipVerification = $false,
    [parameter(Mandatory = $false)] [bool] $KernelMode = $true,
    [parameter(Mandatory = $false)] [string] $ResourceFile = "")

Push-Location $OutDir

$KernelModeProject = '<?xml version="1.0" encoding="utf-8"?> <!--   Copyright (c) eBPF for Windows contributors   SPDX-License-Identifier: MIT --> <Project DefaultTargets="Build" ToolsVersion="12.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">   <ItemGroup Label="ProjectConfigurations">     <ProjectConfiguration Include="Debug|x64">       <Configuration>Debug</Configuration>       <Platform>x64</Platform>     </ProjectConfiguration>     <ProjectConfiguration Include="Release|x64">       <Configuration>Release</Configuration>       <Platform>x64</Platform>     </ProjectConfiguration>     <ProjectConfiguration Include="Debug|ARM">       <Configuration>Debug</Configuration>       <Platform>ARM</Platform>     </ProjectConfiguration>     <ProjectConfiguration Include="Release|ARM">       <Configuration>Release</Configuration>       <Platform>ARM</Platform>     </ProjectConfiguration>     <ProjectConfiguration Include="Debug|ARM64">       <Configuration>Debug</Configuration>       <Platform>ARM64</Platform>     </ProjectConfiguration>     <ProjectConfiguration Include="Release|ARM64">       <Configuration>Release</Configuration>       <Platform>ARM64</Platform>     </ProjectConfiguration>   </ItemGroup>   <PropertyGroup Label="Globals">     <ProjectGuid>{172DFDF9-3B0D-44AD-B780-92627EA469A2}</ProjectGuid>     <TemplateGuid>{dd38f7fc-d7bd-488b-9242-7d8754cde80d}</TemplateGuid>     <TargetFrameworkVersion>v4.5</TargetFrameworkVersion>     <MinimumVisualStudioVersion>12.0</MinimumVisualStudioVersion>     <Configuration>Debug</Configuration>     <Platform Condition="''$(Platform)'' == ''''">Win32</Platform>     <RootNamespace>$(FileName)</RootNamespace>     <WindowsTargetPlatformVersion>$(LatestTargetPlatformVersion)</WindowsTargetPlatformVersion>     <ProjectName>$(FileName)_km</ProjectName>     <!-- Required for Microsoft OneBranch builds -->     <UseInternalMSUniCrtPackage>true</UseInternalMSUniCrtPackage>     <UndockedKernelModeBuild>true</UndockedKernelModeBuild>   </PropertyGroup>   <Import Project="$(VCTargetsPath)\Microsoft.Cpp.Default.props" />   <PropertyGroup>     <TargetVersion>Windows10</TargetVersion>     <UseDebugLibraries>true</UseDebugLibraries>     <PlatformToolset>WindowsKernelModeDriver10.0</PlatformToolset>     <ConfigurationType>Driver</ConfigurationType>     <DriverType>WDM</DriverType>     <Driver_SpectreMitigation>Spectre</Driver_SpectreMitigation>   </PropertyGroup>   <Import Project="$(VCTargetsPath)\Microsoft.Cpp.props" />   <ImportGroup Label="ExtensionSettings">   </ImportGroup>   <ImportGroup Label="PropertySheets">     <Import Project="$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props" Condition="exists(''$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props'')" Label="LocalAppDataPlatform" />   </ImportGroup>   <PropertyGroup Label="UserMacros" />   <PropertyGroup />   <PropertyGroup>     <DebuggerFlavor>DbgengKernelDebugger</DebuggerFlavor>     <TargetName>$(FileName)</TargetName>   </PropertyGroup>   <ItemDefinitionGroup>     <PreBuildEvent>       <Command>$(BinDir)bpf2c --bpf $(FileName).o --sys $(FileName)_driver.c  $(AdditionalOptions)</Command>     </PreBuildEvent>     <ClCompile>       <AdditionalIncludeDirectories>$(IncludeDir);%(AdditionalIncludeDirectories)</AdditionalIncludeDirectories>       <DisableSpecificWarnings>4189;4245;%(DisableSpecificWarnings)</DisableSpecificWarnings>       <WholeProgramOptimization>true</WholeProgramOptimization>     </ClCompile>     <Link>       <AdditionalDependencies>Netio.lib;%(AdditionalDependencies)</AdditionalDependencies>       <LinkTimeCodeGeneration>UseLinkTimeCodeGeneration</LinkTimeCodeGeneration>     </Link>     <DriverSign>       <FileDigestAlgorithm>SHA256</FileDigestAlgorithm>     </DriverSign>   </ItemDefinitionGroup>   <ItemGroup>     <FilesToPackage Include="$(TargetPath)" />   </ItemGroup>   <ItemGroup>     <ClCompile Include="$(FileName)_driver.c" />   </ItemGroup>   <ItemDefinitionGroup Condition="''$(Configuration)''==''Release''">     <ClCompile>       <Optimization>MaxSpeed</Optimization>       <FunctionLevelLinking>true</FunctionLevelLinking>       <IntrinsicFunctions>true</IntrinsicFunctions>     </ClCompile>   </ItemDefinitionGroup>   <Import Project="$(VCTargetsPath)\Microsoft.Cpp.targets" />   <ImportGroup Label="ExtensionTargets">   </ImportGroup>   <ItemGroup Condition="$(ResourceFile)!=''''">     <ResourceCompile Include="$(ResourceFile)" />   </ItemGroup> </Project>'
$UserModeProject = '<?xml version="1.0" encoding="utf-8"?> <!--   Copyright (c) eBPF for Windows contributors   SPDX-License-Identifier: MIT --> <Project DefaultTargets="Build" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">   <ItemGroup Label="ProjectConfigurations">     <ProjectConfiguration Include="Debug|x64">       <Configuration>Debug</Configuration>       <Platform>x64</Platform>     </ProjectConfiguration>     <ProjectConfiguration Include="NativeOnlyDebug|x64">       <Configuration>NativeOnlyDebug</Configuration>       <Platform>x64</Platform>     </ProjectConfiguration>     <ProjectConfiguration Include="FuzzerDebug|x64">       <Configuration>FuzzerDebug</Configuration>       <Platform>x64</Platform>     </ProjectConfiguration>     <ProjectConfiguration Include="Release|x64">       <Configuration>Release</Configuration>       <Platform>x64</Platform>     </ProjectConfiguration>     <ProjectConfiguration Include="NativeOnlyRelease|x64">       <Configuration>NativeOnlyRelease</Configuration>       <Platform>x64</Platform>     </ProjectConfiguration>   </ItemGroup>   <ItemGroup>     <ClCompile Include="$(FileName)_dll.c" />   </ItemGroup>   <PropertyGroup Label="Globals">     <VCProjectVersion>16.0</VCProjectVersion>     <Keyword>Win32Proj</Keyword>     <ProjectGuid>{1baf5f74-b71f-4088-8677-f27070302b59}</ProjectGuid>     <RootNamespace>$(FileName)dll</RootNamespace>     <WindowsTargetPlatformVersion>10.0</WindowsTargetPlatformVersion>     <ProjectName>$(FileName)_um</ProjectName>   </PropertyGroup>   <Import Project="$(VCTargetsPath)\Microsoft.Cpp.Default.props" />   <PropertyGroup>     <ConfigurationType>DynamicLibrary</ConfigurationType>     <UseDebugLibraries>true</UseDebugLibraries>     <PlatformToolset>v143</PlatformToolset>     <CharacterSet>Unicode</CharacterSet>   </PropertyGroup>   <Import Project="$(VCTargetsPath)\Microsoft.Cpp.props" />   <ImportGroup Label="ExtensionSettings">   </ImportGroup>   <ImportGroup Label="Shared">   </ImportGroup>   <ImportGroup>     <Import Project="$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props" Condition="exists(''$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props'')" Label="LocalAppDataPlatform" />   </ImportGroup>   <PropertyGroup Label="UserMacros" />   <PropertyGroup>     <LinkIncremental>false</LinkIncremental>     <TargetName>$(FileName)_um</TargetName>   </PropertyGroup>   <ItemDefinitionGroup Condition="''$(Configuration)|$(Platform)''==''Debug|x64''">     <ClCompile>       <PreprocessorDefinitions>_DEBUG;_WINDOWS;_USRDLL;%(PreprocessorDefinitions)</PreprocessorDefinitions>       <ConformanceMode>true</ConformanceMode>       <PrecompiledHeader>NotUsing</PrecompiledHeader>       <PrecompiledHeaderFile>pch.h</PrecompiledHeaderFile>       <AdditionalIncludeDirectories>$(IncludeDir);%(AdditionalIncludeDirectories)</AdditionalIncludeDirectories>       <DisableSpecificWarnings>4189;4245;%(DisableSpecificWarnings)</DisableSpecificWarnings>     </ClCompile>     <Link>       <SubSystem>Windows</SubSystem>       <GenerateDebugInformation>true</GenerateDebugInformation>       <EnableUAC>false</EnableUAC>     </Link>     <PreBuildEvent>       <Command>$(BinDir)bpf2c.exe --bpf $(FileName).o --dll $(FileName)_dll.c $(AdditionalOptions)</Command>     </PreBuildEvent>   </ItemDefinitionGroup>   <ItemDefinitionGroup Condition="''$(Configuration)|$(Platform)''==''NativeOnlyDebug|x64''">     <ClCompile>       <PreprocessorDefinitions>_DEBUG;_WINDOWS;_USRDLL;%(PreprocessorDefinitions)</PreprocessorDefinitions>       <ConformanceMode>true</ConformanceMode>       <PrecompiledHeader>NotUsing</PrecompiledHeader>       <PrecompiledHeaderFile>pch.h</PrecompiledHeaderFile>       <AdditionalIncludeDirectories>$(IncludeDir);%(AdditionalIncludeDirectories)</AdditionalIncludeDirectories>       <DisableSpecificWarnings>4189;4245;%(DisableSpecificWarnings)</DisableSpecificWarnings>     </ClCompile>     <Link>       <SubSystem>Windows</SubSystem>       <GenerateDebugInformation>true</GenerateDebugInformation>       <EnableUAC>false</EnableUAC>     </Link>     <PreBuildEvent>       <Command>$(BinDir)bpf2c.exe --bpf $(FileName).o --dll $(FileName)_dll.c $(AdditionalOptions)</Command>     </PreBuildEvent>   </ItemDefinitionGroup>   <ItemDefinitionGroup Condition="''$(Configuration)|$(Platform)''==''FuzzerDebug|x64''">     <ClCompile>       <PreprocessorDefinitions>_DEBUG;_WINDOWS;_USRDLL;%(PreprocessorDefinitions)</PreprocessorDefinitions>       <ConformanceMode>true</ConformanceMode>       <PrecompiledHeader>NotUsing</PrecompiledHeader>       <PrecompiledHeaderFile>pch.h</PrecompiledHeaderFile>       <AdditionalIncludeDirectories>$(IncludeDir);%(AdditionalIncludeDirectories)</AdditionalIncludeDirectories>       <DisableSpecificWarnings>4189;4245;%(DisableSpecificWarnings)</DisableSpecificWarnings>     </ClCompile>     <Link>       <SubSystem>Windows</SubSystem>       <GenerateDebugInformation>true</GenerateDebugInformation>       <EnableUAC>false</EnableUAC>     </Link>     <PreBuildEvent>       <Command>$(BinDir)bpf2c.exe --bpf $(FileName).o --dll $(FileName)_dll.c $(AdditionalOptions)</Command>     </PreBuildEvent>   </ItemDefinitionGroup>   <ItemDefinitionGroup Condition="''$(Configuration)|$(Platform)''==''Release|x64''">     <ClCompile>       <PreprocessorDefinitions>NDEBUG;_WINDOWS;_USRDLL;%(PreprocessorDefinitions)</PreprocessorDefinitions>       <ConformanceMode>true</ConformanceMode>       <PrecompiledHeader>NotUsing</PrecompiledHeader>       <PrecompiledHeaderFile>pch.h</PrecompiledHeaderFile>       <AdditionalIncludeDirectories>$(IncludeDir);%(AdditionalIncludeDirectories)</AdditionalIncludeDirectories>       <DisableSpecificWarnings>4189;4245;%(DisableSpecificWarnings)</DisableSpecificWarnings>     </ClCompile>     <Link>       <SubSystem>Windows</SubSystem>       <EnableCOMDATFolding>true</EnableCOMDATFolding>       <OptimizeReferences>true</OptimizeReferences>       <GenerateDebugInformation>true</GenerateDebugInformation>       <EnableUAC>false</EnableUAC>     </Link>     <PreBuildEvent>       <Command>$(BinDir)bpf2c.exe --bpf $(FileName).o --dll $(FileName)_dll.c $(AdditionalOptions)</Command>     </PreBuildEvent>   </ItemDefinitionGroup>   <ItemDefinitionGroup Condition="''$(Configuration)|$(Platform)''==''NativeOnlyRelease|x64''">     <ClCompile>       <PreprocessorDefinitions>NDEBUG;_WINDOWS;_USRDLL;%(PreprocessorDefinitions)</PreprocessorDefinitions>       <ConformanceMode>true</ConformanceMode>       <PrecompiledHeader>NotUsing</PrecompiledHeader>       <PrecompiledHeaderFile>pch.h</PrecompiledHeaderFile>       <AdditionalIncludeDirectories>$(IncludeDir);%(AdditionalIncludeDirectories)</AdditionalIncludeDirectories>       <DisableSpecificWarnings>4189;4245;%(DisableSpecificWarnings)</DisableSpecificWarnings>     </ClCompile>     <Link>       <SubSystem>Windows</SubSystem>       <EnableCOMDATFolding>true</EnableCOMDATFolding>       <OptimizeReferences>true</OptimizeReferences>       <GenerateDebugInformation>true</GenerateDebugInformation>       <EnableUAC>false</EnableUAC>     </Link>     <PreBuildEvent>       <Command>$(BinDir)bpf2c.exe --bpf $(FileName).o --dll $(FileName)_dll.c $(AdditionalOptions)</Command>     </PreBuildEvent>   </ItemDefinitionGroup>   <ItemDefinitionGroup Condition="''$(Configuration)''==''Release''">     <ClCompile>       <Optimization>MaxSpeed</Optimization>       <FunctionLevelLinking>true</FunctionLevelLinking>       <IntrinsicFunctions>true</IntrinsicFunctions>       <BasicRuntimeChecks>Default</BasicRuntimeChecks>     </ClCompile>   </ItemDefinitionGroup>   <ItemDefinitionGroup Condition="''$(Configuration)''==''NativeOnlyRelease''">     <ClCompile>       <Optimization>MaxSpeed</Optimization>       <FunctionLevelLinking>true</FunctionLevelLinking>       <IntrinsicFunctions>true</IntrinsicFunctions>       <BasicRuntimeChecks>Default</BasicRuntimeChecks>     </ClCompile>   </ItemDefinitionGroup>   <ItemGroup Condition="$(ResourceFile)!=''''">     <ResourceCompile Include="$(ResourceFile)" />   </ItemGroup>   <Import Project="$(VCTargetsPath)\Microsoft.Cpp.targets" />   <ImportGroup Label="ExtensionTargets">   </ImportGroup> </Project>'

# If program name ends with .o, remove the suffix
if ($FileName.EndsWith(".o")) {
    $FileName = $FileName.Substring(0, $FileName.Length - 2)
}

# SkipVerification is only supported for Debug builds.
if ($Configuration -eq "Release" -and $SkipVerification) {
    throw "Invalid parameter. SkipVerification is only supported for Debug builds"
}

if ((Get-Command 'msbuild.exe' -ErrorAction SilentlyContinue) -eq $null) {
    throw "Unable to locate msbuild.exe. This command needs to run within a 'Developer Command Prompt'"
}

$fileExists = Test-Path -Path ("$FileName.o")
if (!$fileExists) {
    $errorString = "Can't find program file: " + "$FileName.o"
    throw $errorString
}

$TempDir = "$OutDir\$FileName"

if ($KernelMode) {
    $TempDir += "_km"
}
else {
    $TempDir += "_um"
}

mkdir -Force $TempDir
Copy-Item -Path "$FileName.o" -Destination "$TempDir\"
cd $TempDir

if ($KernelMode) {
    $ProjectFile = "$FileName.vcxproj"
    Set-Content -Path $ProjectFile -Value $KernelModeProject
}
else {
    $ProjectFile = "$FileName_um.vcxproj"
    Set-Content -Path $ProjectFile -Value $UserModeProject
}

$AdditionalOptions = If ($SkipVerification) {"--no-verify"} Else {""}

if ($PSBoundParameters.ContainsKey("Type")) {
    $AdditionalOptions += " --type $Type"
}

msbuild /p:BinDir="$BinDir\" /p:OutDir="$OutDir\" /p:IncludeDir="$IncludeDir" /p:Configuration="$Configuration" /p:Platform="$Platform" /p:FileName="$FileName" /p:AdditionalOptions="$AdditionalOptions" /p:ResourceFile="$ResourceFile" $ProjectFile

if ($LASTEXITCODE -ne 0) {
    throw "Build failed for $FileName.o"
}

Pop-Location
